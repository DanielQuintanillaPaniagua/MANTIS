"""BOLA detection (Broken Object Level Authorization).

Strategy:
1. Identify each identity's "scope" by calling /me (or alternatives).
2. Find GET operations with a path parameter (e.g. GET /invoices/{id}).
3. For each such operation:
   a. List resources with a privileged identity (or the first one).
   b. For each ID, compare the response for EACH identity.
   c. If an identity gets 200 AND the resource has an ownership field
      that does not match that identity's scope, report BOLA.

This module does NOT know V1 exists. It follows the generic rule:
"an identity accessing a resource it does not own is suspicious".
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, NamedTuple

import httpx

from mantis.analysis.models import (
    Confidence,
    Evidence,
    Finding,
    FindingType,
    Severity,
)
from mantis.analysis.payloads import unwrap_list, unwrap_object
from mantis.analysis.result import AssessmentState, ScanResult
from mantis.core.config import MantisConfig
from mantis.core.ownership import parse_ownership_field
from mantis.spec.models import ApiSpec, HttpMethod, Operation
from mantis.transport.client import MantisClient

MAX_LISTED_RESOURCES = 20
FALLBACK_ID_RANGE = range(1, 11)


AUTH_TYPES = ("api-key", "bearer")
DEFAULT_API_KEY_HEADER = "X-API-Key"
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


@dataclass(frozen=True)
class Identity:
    """A named identity and the credential it authenticates with.

    ``auth_type`` is ``"api-key"`` (the key goes in ``header_name``, default
    ``X-API-Key``) or ``"bearer"`` (``Authorization: Bearer <token>``). The
    field is still called ``api_key`` for backward compatibility; for bearer
    identities it holds the token.
    """

    name: str
    api_key: str
    base_url: str
    auth_type: str = "api-key"
    header_name: str = DEFAULT_API_KEY_HEADER

    def __post_init__(self) -> None:
        if self.auth_type not in AUTH_TYPES:
            raise ValueError(f"auth_type must be one of {AUTH_TYPES}, got {self.auth_type!r}")
        if not _HEADER_NAME_RE.match(self.header_name):
            raise ValueError(f"invalid header name: {self.header_name!r}")
        if "\r" in self.api_key or "\n" in self.api_key:
            raise ValueError("credentials must not contain line breaks")

    def headers(self) -> dict[str, str]:
        if self.auth_type == "bearer":
            return {"Authorization": f"Bearer {self.api_key}"}
        return {self.header_name: self.api_key}


def _assess_severity(method: HttpMethod, leaked_data: dict | None = None) -> Severity:
    """Assess the severity of a BOLA finding based on method and leaked data."""
    if method is HttpMethod.DELETE:
        return Severity.CRITICAL
    if method in (HttpMethod.PUT, HttpMethod.PATCH):
        return Severity.HIGH
    if leaked_data:
        sensitive_keywords = {"password", "token", "secret", "ssn", "credit_card", "api_key"}
        keys = {str(k).lower() for k in leaked_data.keys()}
        if keys & sensitive_keywords:
            return Severity.CRITICAL
    return Severity.HIGH


def detect_bola(
    spec: ApiSpec,
    client: MantisClient,
    config: MantisConfig,
    identities: list[Identity],
) -> ScanResult:
    """Detect BOLA across a matrix of identities."""
    if not identities:
        return ScanResult(state=AssessmentState.OMITTED, reason="No identities provided")

    scopes: dict[str, dict[str, str] | None] = {}
    for identity in identities:
        scopes[identity.name] = _resolve_scope(client, identity, config)

    lister = identities[0]
    lister_scope = scopes[lister.name]

    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    unlisted: list[str] = []  # operations whose resources could not be enumerated
    uncomparable: dict[str, str] = {}  # operation path -> why ownership was not comparable

    for op in spec.operations:
        if op.method is not HttpMethod.GET:
            continue
        path_param = _first_path_param(op)
        if path_param is None:
            continue

        parent_path = _parent_path(op.path)
        if parent_path is None:
            continue

        resource_ids = _list_resource_ids(client, lister, parent_path, config, path_param)
        if not resource_ids:
            resource_ids = [str(i) for i in FALLBACK_ID_RANGE]
            if op.path not in unlisted:
                unlisted.append(op.path)

        for resource_id in resource_ids[:MAX_LISTED_RESOURCES]:
            for identity in identities:
                if identity.name == lister.name:
                    continue

                scope = scopes[identity.name]
                if scope is None:
                    continue

                key = (op.path, resource_id, identity.name)
                if key in seen:
                    continue
                seen.add(key)

                outcome = _probe_resource(
                    client=client,
                    operation=op,
                    path_param=path_param,
                    resource_id=resource_id,
                    identity=lister,
                    identity_scope=lister_scope,
                    test_identity=identity,
                    test_scope=scope,
                    config=config,
                )
                if outcome.finding is not None:
                    findings.append(outcome.finding)
                elif outcome.note is not None:
                    uncomparable.setdefault(op.path, outcome.note)

    if findings:
        return ScanResult(state=AssessmentState.CONFIRMED, findings=tuple(findings))

    if all(s is None for s in scopes.values()):
        return ScanResult(
            state=AssessmentState.INCONCLUSIVE, reason="Could not resolve scope for any identity"
        )

    reasons: list[str] = []
    if unlisted:
        reasons.append(
            "Could not enumerate resources, used fallback IDs for: " + ", ".join(unlisted)
        )
    for path, note in uncomparable.items():
        reasons.append(f"{path}: {note}")
    if reasons:
        return ScanResult(state=AssessmentState.INCONCLUSIVE, reason="; ".join(reasons))

    return ScanResult(state=AssessmentState.NOT_FOUND)


def detect_bola_write(
    spec: ApiSpec,
    client: MantisClient,
    config: MantisConfig,
    identities: list[Identity],
) -> ScanResult:
    """Detect BOLA in write operations (PUT, PATCH, DELETE)."""
    if not config.reset_endpoint:
        return ScanResult(state=AssessmentState.OMITTED, reason="No reset_endpoint configured.")
    if not identities:
        return ScanResult(state=AssessmentState.OMITTED, reason="No identities provided")

    lister = identities[0]
    findings: list[Finding] = []

    for op in spec.operations:
        if op.method not in (HttpMethod.PUT, HttpMethod.PATCH, HttpMethod.DELETE):
            continue
        path_param = _first_path_param(op)
        if path_param is None:
            continue
        parent_path = _parent_path(op.path)
        if parent_path is None:
            continue
        read_path = _derive_read_path(op.path, path_param)
        if read_path is None:
            continue

        resource_ids = _list_resource_ids(client, lister, parent_path, config, path_param)
        if not resource_ids:
            continue

        for resource_id in resource_ids[:3]:
            if not _reset_lab(client, lister, config):
                return ScanResult(
                    state=AssessmentState.INCONCLUSIVE, reason="Reset failed before write test."
                )

            url_read = lister.base_url.rstrip("/") + read_path.replace(
                "{" + path_param + "}", resource_id
            )
            try:
                resp_init = client.get(url_read, headers=lister.headers())
                initial_state = resp_init.json()
            except Exception:
                continue

            for identity in identities[1:]:
                url_write = identity.base_url.rstrip("/") + op.path.replace(
                    "{" + path_param + "}", resource_id
                )
                payload = (
                    {"status": "hacked_by_mantis"}
                    if op.method in (HttpMethod.PUT, HttpMethod.PATCH)
                    else None
                )

                try:
                    resp_write = client.request(
                        op.method.value, url_write, headers=identity.headers(), json=payload
                    )
                except httpx.HTTPError:
                    continue

                if resp_write.status_code in (200, 201, 204):
                    # Intentar restaurar
                    reset_ok = _reset_lab(client, lister, config)
                    restored = False
                    if reset_ok:
                        restored = _verify_state(
                            client,
                            lister,
                            read_path,
                            path_param,
                            resource_id,
                            initial_state,
                            config,
                        )

                    if not restored:
                        return ScanResult(
                            state=AssessmentState.INCONCLUSIVE,
                            reason=f"Could not restore state after {op.method.value} on resource {resource_id}. Aborting.",
                        )

                    findings.append(
                        Finding(
                            id=f"BOLA-{op.method.value}-{op.path.replace('/', '_')}-{resource_id}-{identity.name}",
                            type=FindingType.BOLA,
                            severity=_assess_severity(op.method, initial_state),
                            confidence=Confidence.HIGH,
                            operation_method=op.method.value,
                            operation_path=op.path,
                            identity=identity.name,
                            summary=f"{identity.name} could {op.method.value} resource {resource_id}",
                            details=f"Identity '{identity.name}' executed {op.method.value} {op.path} on resource {resource_id} and received {resp_write.status_code}.",
                            evidence=(
                                Evidence(
                                    description="Read initial state",
                                    method="GET",
                                    url=url_read,
                                    status=200,
                                ),
                                Evidence(
                                    description=f"Unauthorized {op.method.value}",
                                    method=op.method.value,
                                    url=url_write,
                                    status=resp_write.status_code,
                                ),
                            ),
                            reproduction=(
                                "1. Reset lab",
                                f"2. As {identity.name}, execute {op.method.value} {url_write}",
                                f"3. Expected 403, got {resp_write.status_code}",
                            ),
                        )
                    )
                    break

    if findings:
        return ScanResult(state=AssessmentState.CONFIRMED, findings=tuple(findings))
    return ScanResult(state=AssessmentState.NOT_FOUND)


def _resolve_scope(
    client: MantisClient, identity: Identity, config: MantisConfig
) -> dict[str, str] | None:
    for path in config.identity_endpoints:
        url = identity.base_url.rstrip("/") + path
        try:
            response = client.get(url, headers=identity.headers())
        except httpx.HTTPError:
            continue
        if response.status_code != 200:
            continue
        try:
            data = response.json()
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        mappings = [parse_ownership_field(entry) for entry in config.ownership_fields]
        holder = unwrap_object(data, [identity_field for _, identity_field in mappings])
        if holder is None:
            continue
        # Keyed by the *resource* field, because that is what gets compared later.
        scope = {
            resource_field: str(holder[identity_field])
            for resource_field, identity_field in mappings
            if identity_field in holder and holder[identity_field] is not None
        }
        if scope:
            return scope
    return None


def _verify_state(
    client: MantisClient,
    identity: Identity,
    read_path: str,
    path_param: str,
    resource_id: str,
    expected_state: dict[str, Any],
    config: MantisConfig,
) -> bool:
    url = identity.base_url.rstrip("/") + read_path.replace("{" + path_param + "}", resource_id)
    try:
        response = client.get(url, headers=identity.headers())
    except httpx.HTTPError:
        return False
    if response.status_code != 200:
        return False
    try:
        data = response.json()
    except ValueError:
        return False
    if not isinstance(data, dict):
        return False
    for field, expected_value in expected_state.items():
        # Both sides are decoded JSON, so compare values directly. Comparing
        # str(data[field]) against the raw value made every non-string field
        # (ids, numbers, booleans, nulls) look "not restored".
        if field in data and data[field] != expected_value:
            return False
    return True


def _first_path_param(op: Operation) -> str | None:
    for p in op.parameters:
        if p.location.value == "path":
            return p.name
    return None


def _parent_path(path: str) -> str | None:
    if "{" not in path:
        return None
    parent = path.split("/{", 1)[0]
    return parent if parent else None


def _derive_read_path(operation_path: str, path_param: str) -> str | None:
    """Return the path up to and including `{path_param}` (the resource read path)."""
    marker = "{" + path_param + "}"
    if marker not in operation_path:
        return None
    idx = operation_path.index(marker) + len(marker)
    return operation_path[:idx]


def _list_resource_ids(
    client: MantisClient,
    identity: Identity,
    parent_path: str,
    config: MantisConfig,
    path_param: str | None = None,
) -> list[str]:
    """List resource ids from a collection endpoint.

    The configured ``resource_id_field`` is tried first, then the name of the
    path parameter (``/users/v1/{username}`` -> ``username``), then ``id``.
    The first field that yields ids wins, so one global setting no longer
    breaks collections that name their id differently.
    """
    url = identity.base_url.rstrip("/") + parent_path
    try:
        response = client.get(url, headers=identity.headers())
    except httpx.HTTPError:
        return []
    if response.status_code != 200:
        return []
    try:
        data = response.json()
    except ValueError:
        return []
    items = unwrap_list(data)
    if items is None:
        return []
    candidates = [config.resource_id_field]
    for extra in (path_param, "id"):
        if extra and extra not in candidates:
            candidates.append(extra)
    for field in candidates:
        ids = [str(item[field]) for item in items if isinstance(item, dict) and field in item]
        if ids:
            return ids
    return []


def _reset_lab(client: MantisClient, identity: Identity, config: MantisConfig) -> bool:
    if not config.reset_endpoint:
        return False
    url = identity.base_url.rstrip("/") + config.reset_endpoint
    try:
        response = client.post(url, headers=identity.headers())
    except httpx.HTTPError:
        return False
    return response.status_code in (200, 204)


class _ProbeOutcome(NamedTuple):
    """Result of one cross-identity read: a finding, a note on why it could not
    be judged, or neither (compared, same owner or access denied)."""

    finding: Finding | None = None
    note: str | None = None


def _probe_resource(
    *,
    client: MantisClient,
    operation: Operation,
    path_param: str,
    resource_id: str,
    identity: Identity,
    identity_scope: dict[str, str] | None,
    test_identity: Identity,
    test_scope: dict[str, str],
    config: MantisConfig,
) -> _ProbeOutcome:
    url_lister = _build_url(identity.base_url, operation.path, path_param, resource_id)
    url_test = _build_url(test_identity.base_url, operation.path, path_param, resource_id)

    try:
        response_lister = client.get(url_lister, headers=identity.headers())
    except httpx.HTTPError:
        return _ProbeOutcome()
    if response_lister.status_code != 200:
        return _ProbeOutcome()

    try:
        response_test = client.get(url_test, headers=test_identity.headers())
    except httpx.HTTPError:
        return _ProbeOutcome()
    if response_test.status_code != 200:
        return _ProbeOutcome()

    try:
        raw_body = response_test.json()
    except ValueError:
        return _ProbeOutcome()
    body_test = unwrap_object(raw_body, test_scope.keys())
    if body_test is None:
        return _ProbeOutcome()

    mismatches = []
    compared = 0
    for field, scope_value in test_scope.items():
        if field in body_test and body_test[field] is not None:
            compared += 1
            resource_value = str(body_test[field])
            if resource_value != scope_value:
                mismatches.append((field, scope_value, resource_value))

    if compared == 0:
        # Both identities read the resource, but nothing in the body says who
        # owns it. Saying "no finding" here would be a false negative.
        seen = ", ".join(sorted(str(k) for k in body_test)[:8]) or "none"
        wanted = ", ".join(sorted(test_scope))
        return _ProbeOutcome(
            note=(
                f"response has none of the ownership fields ({wanted}); fields seen: {seen}. "
                "Use --ownership-field RESOURCE_FIELD=IDENTITY_FIELD"
            )
        )

    if not mismatches:
        return _ProbeOutcome()

    evidence = (
        Evidence(
            description=f"{identity.name} reads resource {resource_id}",
            method="GET",
            url=url_lister,
            status=response_lister.status_code,
            response_size=len(response_lister.content),
        ),
        Evidence(
            description=f"{test_identity.name} reads resource {resource_id}",
            method="GET",
            url=url_test,
            status=response_test.status_code,
            response_size=len(response_test.content),
        ),
    )

    mismatch_desc = ", ".join(f"{f}: {i} vs {r}" for f, i, r in mismatches)

    finding = Finding(
        id=f"BOLA-{operation.path.replace('/', '_')}-{resource_id}-{test_identity.name}",
        type=FindingType.BOLA,
        severity=_assess_severity(operation.method, body_test),
        confidence=Confidence.HIGH,
        operation_method=operation.method.value,
        operation_path=operation.path,
        identity=test_identity.name,
        summary=f"{test_identity.name} can access resource {resource_id} outside its scope ({mismatch_desc})",
        details=(
            f"Identity '{test_identity.name}' (scope: {test_scope}) accessed resource '{resource_id}' "
            f"via {operation.method.value} {operation.path}. Expected 403, got 200. "
            f"Ownership mismatch ({mismatch_desc})."
        ),
        evidence=evidence,
        reproduction=(
            f"1. Use identity '{test_identity.name}'",
            f"2. GET {url_test}",
            f"3. Expected 403, got {response_test.status_code}",
        ),
    )
    return _ProbeOutcome(finding=finding)


def _build_url(base_url: str, path: str, param: str, value: str) -> str:
    return base_url.rstrip("/") + path.replace("{" + param + "}", value)
