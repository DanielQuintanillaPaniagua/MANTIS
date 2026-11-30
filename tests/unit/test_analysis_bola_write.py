"""Unit tests for BOLA detection on write operations (PUT, PATCH, DELETE).

Regression test: `detect_bola_write` used to call `_derive_read_path`, which
only existed in `sequences.py`, so any spec with a write operation raised
`NameError`. The lab has no write operations, so only a unit test catches it.
"""

import httpx

from mantis.analysis.authorization import Identity, detect_bola_write
from mantis.analysis.models import FindingType, Severity
from mantis.analysis.result import AssessmentState
from mantis.core.config import MantisConfig
from mantis.spec.models import (
    ApiSpec,
    HttpMethod,
    Operation,
    Parameter,
    ParameterLocation,
)
from mantis.transport.client import MantisClient

ADMIN = Identity("admin", "admin-key", "http://127.0.0.1:8000")
EMPLOYEE = Identity("employee", "employee-key", "http://127.0.0.1:8000")


def _config(reset_endpoint: str | None = "/lab/reset") -> MantisConfig:
    return MantisConfig(
        max_requests=200,
        requests_per_minute=200,
        reset_endpoint=reset_endpoint,
        identity_endpoints=("/me",),
    )


def _spec() -> ApiSpec:
    delete_op = Operation(
        method=HttpMethod.DELETE,
        path="/invoices/{invoice_id}",
        parameters=(Parameter(name="invoice_id", location=ParameterLocation.PATH, required=True),),
    )
    return ApiSpec(openapi_version="3.1.0", title="T", version="1", operations=(delete_op,))


def _client(vulnerable: bool, config: MantisConfig) -> MantisClient:
    state = {"deleted": False}

    def handler(request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        key = request.headers.get("x-api-key")
        if method == "POST" and path == "/lab/reset":
            state["deleted"] = False
            return httpx.Response(200, json={"status": "reset"})
        if method == "GET" and path == "/invoices":
            return httpx.Response(200, json=[{"id": 1}])
        if method == "GET" and path == "/invoices/1":
            if state["deleted"]:
                return httpx.Response(404)
            return httpx.Response(200, json={"id": 1, "status": "draft"})
        if method == "DELETE" and path == "/invoices/1":
            if key == "employee-key" and not vulnerable:
                return httpx.Response(403)
            state["deleted"] = True
            return httpx.Response(204)
        return httpx.Response(404)

    return MantisClient(config, transport=httpx.MockTransport(handler))


def test_detects_bola_on_delete_without_name_error():
    config = _config()
    result = detect_bola_write(_spec(), _client(True, config), config, [ADMIN, EMPLOYEE])
    assert result.state is AssessmentState.CONFIRMED
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.type is FindingType.BOLA
    assert finding.operation_method == "DELETE"
    assert finding.identity == "employee"
    assert finding.severity is Severity.CRITICAL


def test_no_finding_when_delete_is_forbidden():
    config = _config()
    result = detect_bola_write(_spec(), _client(False, config), config, [ADMIN, EMPLOYEE])
    assert result.state is AssessmentState.NOT_FOUND
    assert result.findings == ()


def test_omitted_without_reset_endpoint():
    config = _config(reset_endpoint=None)
    result = detect_bola_write(_spec(), _client(True, config), config, [ADMIN, EMPLOYEE])
    assert result.state is AssessmentState.OMITTED
