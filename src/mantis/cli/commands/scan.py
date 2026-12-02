"""`mantis scan <spec>` command.

Loads an OpenAPI spec, runs authorization detection against the
identities provided, and prints findings.

Exit codes:
    0 -> no findings
    1 -> one or more findings
    2 -> argument error
    3 -> rate limit
    4 -> spec error or log error
    5 -> request executed, evidence not saved
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import httpx

from mantis.analysis.authorization import (
    DEFAULT_API_KEY_HEADER,
    Identity,
    detect_bola,
    detect_bola_write,
)
from mantis.analysis.result import ScanResult
from mantis.analysis.sequences import detect_bfla, detect_state_skip
from mantis.cli.commands.ping import DEFAULT_LOG_PATH
from mantis.cli.target_options import (
    TARGET_HINT,
    add_auth_arguments,
    add_target_arguments,
    announce_targets,
    redacted_headers_for,
    resolve_allowed_targets,
)
from mantis.core.config import MantisConfig
from mantis.reporting.formatters import (
    format_findings_json,
    format_findings_markdown,
)
from mantis.spec.errors import SpecError
from mantis.spec.loader import load_spec
from mantis.spec.parser import parse_spec
from mantis.transport.client import MantisClient, RateLimitExceeded
from mantis.transport.log import EvidenceWriteError, RequestLogWriter
from mantis.transport.policy import TargetNotAllowed


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "scan",
        help="Scan an API spec for authorization issues.",
        description="Run authorization detection against a spec.",
    )
    parser.add_argument("path", type=Path, help="Path to the OpenAPI spec")
    parser.add_argument(
        "--identity",
        action="append",
        required=True,
        metavar="NAME[:KEY]",
        help=(
            "Identity to test. Repeatable. "
            "Format: 'name:key' (legacy) or just 'name' to read key from MANTIS_KEY_<NAME>. "
            "Example: --identity admin:lab-admin-key OR --identity admin (with MANTIS_KEY_ADMIN set)."
        ),
    )
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8000",
        help="Base URL for all requests (default: http://127.0.0.1:8000).",
    )
    parser.add_argument(
        "--sequences",
        action="store_true",
        help="Also run BFLA and state skip detection.",
    )
    parser.add_argument(
        "--privileged-operations",
        action="append",
        default=[],
        metavar="SUBSTRING",
        help="Path substring for operations that only privileged identities should execute.",
    )
    parser.add_argument(
        "--allowed-transition",
        action="append",
        default=[],
        metavar="FIELD:FROM->TO",
        help="Declare an allowed state transition.",
    )
    parser.add_argument(
        "--format",
        choices=("human", "json", "markdown"),
        default="human",
        help="Output format (default: human).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Deprecated: use --format json.",
    )
    parser.add_argument(
        "--save-baseline",
        type=Path,
        default=None,
        metavar="FILE",
        help="Save expected findings to FILE for later regression testing.",
    )
    parser.add_argument(
        "--max-requests",
        type=int,
        default=None,
        help="Override MantisConfig.max_requests for this scan.",
    )
    parser.add_argument(
        "--log",
        type=Path,
        default=DEFAULT_LOG_PATH,
        help=f"Evidence log path (default: {DEFAULT_LOG_PATH}).",
    )
    parser.add_argument(
        "--no-log",
        action="store_true",
        help="Do not write evidence to disk.",
    )
    parser.add_argument(
        "--reset-endpoint",
        type=str,
        default=None,
        help="Endpoint to reset state (e.g. /lab/reset). Required for sequences.",
    )
    parser.add_argument(
        "--identity-endpoint",
        action="append",
        default=[],
        help="Endpoint to fetch identity info (default: /me, /users/me).",
    )
    parser.add_argument(
        "--ownership-field",
        action="append",
        default=[],
        metavar="RESOURCE_FIELD[=IDENTITY_FIELD]",
        help=(
            "Field that names the owner of a resource. Use FIELD when the identity endpoint "
            "returns the same name, or RESOURCE_FIELD=IDENTITY_FIELD when it differs "
            "(for example user=username). Repeatable. Replaces the built-in list "
            "(branch_id, tenant_id, organization_id, owner_id, user_id)."
        ),
    )
    parser.add_argument(
        "--resource-id-field",
        default=None,
        metavar="NAME",
        help="Field that holds each item's identifier in list responses (default: id).",
    )
    add_auth_arguments(parser)
    add_target_arguments(parser)
    parser.set_defaults(func=run)


def _parse_identities(
    pairs: list[str],
    base_url: str,
    auth_type: str = "api-key",
    header_name: str = DEFAULT_API_KEY_HEADER,
) -> list[Identity]:
    result: list[Identity] = []
    for pair in pairs:
        if ":" in pair:
            # Legacy: name:key
            name, _, key = pair.partition(":")
            name = name.strip()
            key = key.strip()
        else:
            # New: just name, read key from env var MANTIS_KEY_<NAME>
            name = pair.strip()
            env_var = f"MANTIS_KEY_{name.upper().replace('-', '_')}"
            key = os.environ.get(env_var, "")
            if not key:
                raise ValueError(
                    f"Identity '{name}' requires key via --identity {name}:<key> "
                    f"or environment variable {env_var}"
                )

        if not name or not key:
            raise ValueError(f"Invalid identity: {pair!r}")
        result.append(
            Identity(
                name=name,
                api_key=key,
                base_url=base_url,
                auth_type=auth_type,
                header_name=header_name,
            )
        )
    return result


def _build_config(args: argparse.Namespace) -> MantisConfig:
    kwargs: dict = {}
    allowed_targets = resolve_allowed_targets(args.allow_host, args.i_am_authorized)
    if allowed_targets:
        kwargs["allowed_targets"] = allowed_targets
    if args.auth_type == "api-key" and args.api_key_header != DEFAULT_API_KEY_HEADER:
        kwargs["redacted_headers"] = redacted_headers_for(args.api_key_header)
    if args.max_requests is not None:
        kwargs["max_requests"] = args.max_requests
        kwargs["requests_per_minute"] = max(20, args.max_requests)
    if args.privileged_operations:
        kwargs["privileged_operations"] = tuple(args.privileged_operations)
    if args.allowed_transition:
        kwargs["allowed_transitions"] = tuple(args.allowed_transition)
    if args.reset_endpoint:
        kwargs["reset_endpoint"] = args.reset_endpoint
    if args.identity_endpoint:
        kwargs["identity_endpoints"] = tuple(args.identity_endpoint)
    if args.ownership_field:
        kwargs["ownership_fields"] = tuple(args.ownership_field)
    if args.resource_id_field:
        kwargs["resource_id_field"] = args.resource_id_field
    return MantisConfig(**kwargs)


def run(args: argparse.Namespace) -> int:
    """Execute `mantis scan`."""
    try:
        identities = _parse_identities(
            args.identity, args.base_url, args.auth_type, args.api_key_header
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if len(identities) < 2:
        print("error: at least two --identity arguments are required", file=sys.stderr)
        return 2

    try:
        config = _build_config(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if len(identities) > config.max_identities:
        print(f"error: too many identities (max: {config.max_identities})", file=sys.stderr)
        return 2

    announce_targets(args.base_url, config.allowed_targets)

    try:
        data = load_spec(args.path, config=config)
        spec = parse_spec(data)
    except SpecError as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 4

    log_writer: RequestLogWriter | None = None
    if not args.no_log:
        try:
            log_writer = RequestLogWriter(args.log)
        except OSError as exc:
            print(f"error: cannot open log file {args.log}: {exc}", file=sys.stderr)
            return 4

    all_findings: list = []
    assessment_states: dict[str, str] = {}
    assessment_reasons: dict[str, str] = {}

    try:
        with MantisClient(config, log_writer=log_writer) as client:
            res_bola = detect_bola(spec, client, config, identities)
            _record(assessment_states, assessment_reasons, "BOLA_GET", res_bola)
            all_findings.extend(res_bola.findings)

            res_bola_write = detect_bola_write(spec, client, config, identities)
            _record(assessment_states, assessment_reasons, "BOLA_WRITE", res_bola_write)
            all_findings.extend(res_bola_write.findings)

            if args.sequences:
                if len(identities) >= 2:
                    res_bfla = detect_bfla(spec, client, config, identities[0], identities[1:])
                    _record(assessment_states, assessment_reasons, "BFLA", res_bfla)
                    all_findings.extend(res_bfla.findings)

                res_skip = detect_state_skip(
                    spec, client, config, identities[1:], reset_identity=identities[0]
                )
                _record(assessment_states, assessment_reasons, "STATE_SKIP", res_skip)
                all_findings.extend(res_skip.findings)
    except EvidenceWriteError as exc:
        print(f"error: request executed but evidence not saved: {exc}", file=sys.stderr)
        return 5
    except TargetNotAllowed as exc:
        print(f"error: target not allowed: {exc}", file=sys.stderr)
        print(TARGET_HINT, file=sys.stderr)
        return 4
    except RateLimitExceeded as exc:
        print(f"error: {exc}", file=sys.stderr)
        print("hint: use --max-requests N to raise the session limit", file=sys.stderr)
        return 3
    except httpx.HTTPError as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        if log_writer is not None:
            log_writer.close()

    findings = tuple(all_findings)

    if args.save_baseline is not None:
        _save_baseline(
            path=args.save_baseline,
            spec_path=args.path,
            spec_title=spec.title,
            args=args,
            identities=identities,
            findings=findings,
        )

    output_format = "json" if args.json else args.format

    if output_format == "json":
        print(format_findings_json(findings, spec_title=spec.title))
    elif output_format == "markdown":
        print(format_findings_markdown(findings, spec_title=spec.title))
    else:
        _print_human(findings, identities, args.sequences, assessment_states, assessment_reasons)

    return 1 if findings else 0


def _save_baseline(
    *,
    path: Path,
    spec_path: Path,
    spec_title: str,
    args: argparse.Namespace,
    identities: list[Identity],
    findings: tuple,
) -> None:
    payload = {
        "spec": str(spec_path),
        "spec_title": spec_title,
        "options": {
            "sequences": args.sequences,
            "privileged_operations": list(args.privileged_operations),
            "allowed_transitions": list(args.allowed_transition),
            "max_requests": args.max_requests,
            "base_url": args.base_url,
            "reset_endpoint": args.reset_endpoint,
            "identity_endpoints": list(args.identity_endpoint),
            # Not secret. Allowed hosts are deliberately NOT saved: every run has to
            # authorize its targets again with --allow-host and --i-am-authorized.
            "auth_type": args.auth_type,
            "api_key_header": args.api_key_header,
            "ownership_fields": list(args.ownership_field),
            "resource_id_field": args.resource_id_field,
        },
        "identities": [{"name": i.name} for i in identities],
        "expected_findings": [{"id": f.id, "type": f.type.value} for f in findings],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"Baseline saved to {path}", file=sys.stderr)


def _record(
    states: dict[str, str], reasons: dict[str, str], check: str, result: ScanResult
) -> None:
    states[check] = result.state.value
    if result.reason:
        reasons[check] = result.reason


def _print_human(
    findings,
    identities: list[Identity],
    sequences: bool,
    states: dict[str, str] | None = None,
    reasons: dict[str, str] | None = None,
) -> None:
    print("MANTIS :: SCAN")
    print()
    print("Identities:")
    for i in identities:
        print(f"  - {i.name}")
    if sequences:
        print("Mode: BOLA + BFLA + state skip")
    else:
        print("Mode: BOLA only (use --sequences for more)")

    if states:
        print("Assessment States:")
        for check, state in states.items():
            print(f"  - {check:12s}: {state}")
            if reasons and check in reasons and state != "CONFIRMED":
                print(f"      reason: {reasons[check]}")
        print()

    print(f"Findings: {len(findings)}")
    print()
    if not findings:
        print("No findings.")
        return

    for f in findings:
        print(f"[{f.severity.value.upper()}] {f.id}")
        print(f"  Type: {f.type.value}")
        print(f"  Operation: {f.operation_method} {f.operation_path}")
        print(f"  Identity: {f.identity}")
        print(f"  Confidence: {f.confidence.value}")
        print(f"  Summary: {f.summary}")
        print("  Reproduction:")
        for step in f.reproduction:
            print(f"    {step}")
        print()
