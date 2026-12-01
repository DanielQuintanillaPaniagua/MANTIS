"""End-to-end tests for scanning a target that is not the bundled lab.

A tiny fake API runs on a random local port (not 8000), so no real network and
no third-party system is touched. It checks which credentials it receives and
counts requests, which lets us prove that:

- without --allow-host and --i-am-authorized, nothing is sent;
- with them, the scan works and uses the chosen authentication;
- tokens never reach the evidence log or the baseline.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from mantis.cli.main import main

ADMIN_TOKEN = "admin-token-SECRET-1"
EMPLOYEE_TOKEN = "employee-token-SECRET-2"
SCOPES = {ADMIN_TOKEN: "S001", EMPLOYEE_TOKEN: "S001"}
INVOICE_BRANCH = {1: "S001", 2: "S002"}  # invoice 2 belongs to another branch

SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "Fake external API", "version": "1.0.0"},
    "paths": {
        "/me": {"get": {"responses": {"200": {"description": "OK"}}}},
        "/invoices": {"get": {"responses": {"200": {"description": "OK"}}}},
        "/invoices/{invoice_id}": {
            "get": {
                "parameters": [
                    {
                        "name": "invoice_id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "integer"},
                    }
                ],
                "responses": {"200": {"description": "OK"}},
            }
        },
    },
}


class _FakeApi(ThreadingHTTPServer):
    """API that is vulnerable to BOLA on purpose and records what it receives."""

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.seen: list[dict[str, str]] = []

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    @property
    def target(self) -> str:
        return f"127.0.0.1:{self.server_address[1]}"


class _Handler(BaseHTTPRequestHandler):
    server: _FakeApi

    def log_message(self, *args) -> None:  # keep test output quiet
        pass

    def _credential(self) -> str | None:
        auth = self.headers.get("Authorization")
        if auth and auth.startswith("Bearer "):
            return auth[len("Bearer ") :]
        return self.headers.get("X-Auth-Token")

    def _send(self, status: int, body) -> None:
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        self.server.seen.append({k.lower(): v for k, v in self.headers.items()})
        token = self._credential()
        if token not in SCOPES:
            self._send(401, {"detail": "unauthorized"})
            return
        if self.path == "/me":
            self._send(200, {"branch_id": SCOPES[token]})
        elif self.path == "/invoices":
            self._send(200, [{"id": i, "branch_id": b} for i, b in INVOICE_BRANCH.items()])
        elif self.path.startswith("/invoices/"):
            invoice_id = int(self.path.rsplit("/", 1)[1])
            if invoice_id in INVOICE_BRANCH:
                # Missing object-level check: any valid token can read any invoice.
                self._send(200, {"id": invoice_id, "branch_id": INVOICE_BRANCH[invoice_id]})
            else:
                self._send(404, {"detail": "not found"})
        else:
            self._send(404, {"detail": "not found"})


@pytest.fixture
def fake_api():
    server = _FakeApi()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


@pytest.fixture
def spec_path(tmp_path: Path) -> Path:
    path = tmp_path / "spec.json"
    path.write_text(json.dumps(SPEC), encoding="utf-8")
    return path


def _scan_args(spec_path: Path, api: _FakeApi, *extra: str) -> list[str]:
    return [
        "scan",
        str(spec_path),
        "--identity",
        f"admin:{ADMIN_TOKEN}",
        "--identity",
        f"employee:{EMPLOYEE_TOKEN}",
        "--base-url",
        api.base_url,
        "--max-requests",
        "100",
        *extra,
    ]


# ------------------------------------------------------------ nothing is sent by default


def test_external_target_is_blocked_by_default(spec_path, fake_api, capsys):
    code = main(_scan_args(spec_path, fake_api, "--auth-type", "bearer", "--no-log"))

    assert code == 4
    assert fake_api.seen == []
    err = capsys.readouterr().err
    assert "target not allowed" in err
    assert "--allow-host" in err


def test_allow_host_without_authorization_flag_sends_nothing(spec_path, fake_api, capsys):
    code = main(
        _scan_args(
            spec_path,
            fake_api,
            "--auth-type",
            "bearer",
            "--allow-host",
            fake_api.target,
            "--no-log",
        )
    )

    assert code == 2
    assert fake_api.seen == []
    assert "--i-am-authorized" in capsys.readouterr().err


@pytest.mark.parametrize("bad", ["*.example.com:443", "127.0.0.1", "http://127.0.0.1:5000"])
def test_malformed_allow_host_sends_nothing(spec_path, fake_api, bad):
    code = main(
        _scan_args(spec_path, fake_api, "--allow-host", bad, "--i-am-authorized", "--no-log")
    )

    assert code == 2
    assert fake_api.seen == []


def test_authorizing_a_different_host_does_not_unlock_this_one(spec_path, fake_api):
    code = main(
        _scan_args(
            spec_path,
            fake_api,
            "--auth-type",
            "bearer",
            "--allow-host",
            "staging.example.com:443",
            "--i-am-authorized",
            "--no-log",
        )
    )

    assert code == 4
    assert fake_api.seen == []


# ------------------------------------------------------------ authorized scan with bearer


def test_scan_with_bearer_finds_bola_and_sends_authorization_header(
    spec_path, fake_api, tmp_path, capsys
):
    log_path = tmp_path / "evidence.jsonl"
    code = main(
        _scan_args(
            spec_path,
            fake_api,
            "--auth-type",
            "bearer",
            "--allow-host",
            fake_api.target,
            "--i-am-authorized",
            "--log",
            str(log_path),
        )
    )

    captured = capsys.readouterr()
    assert code == 1, captured.err
    assert "BOLA" in captured.out
    assert "employee" in captured.out
    assert "notice: external targets authorized" in captured.err

    assert fake_api.seen, "the scan should have reached the fake API"
    for headers in fake_api.seen:
        assert headers.get("authorization", "").startswith("Bearer ")
        assert "x-api-key" not in headers

    log_text = log_path.read_text(encoding="utf-8")
    assert log_text.strip(), "evidence log should not be empty"
    assert ADMIN_TOKEN not in log_text
    assert EMPLOYEE_TOKEN not in log_text
    assert "REDACTED" in log_text


def test_scan_with_custom_api_key_header_redacts_it_in_the_log(spec_path, fake_api, tmp_path):
    log_path = tmp_path / "evidence.jsonl"
    code = main(
        _scan_args(
            spec_path,
            fake_api,
            "--auth-type",
            "api-key",
            "--api-key-header",
            "X-Auth-Token",
            "--allow-host",
            fake_api.target,
            "--i-am-authorized",
            "--log",
            str(log_path),
        )
    )

    assert code == 1
    assert all(h.get("x-auth-token") in SCOPES for h in fake_api.seen)
    log_text = log_path.read_text(encoding="utf-8")
    assert ADMIN_TOKEN not in log_text
    assert EMPLOYEE_TOKEN not in log_text


def test_wrong_auth_type_gets_no_data(spec_path, fake_api):
    """X-API-Key is not what this API expects, so nothing is exposed."""
    code = main(
        _scan_args(
            spec_path,
            fake_api,
            "--allow-host",
            fake_api.target,
            "--i-am-authorized",
            "--no-log",
        )
    )

    assert code == 0  # no findings: every request was rejected with 401


# ------------------------------------------------------------ baselines and regression


def test_baseline_stores_auth_type_but_never_tokens_or_allowed_hosts(spec_path, fake_api, tmp_path):
    baseline = tmp_path / "baseline.json"
    main(
        _scan_args(
            spec_path,
            fake_api,
            "--auth-type",
            "bearer",
            "--allow-host",
            fake_api.target,
            "--i-am-authorized",
            "--save-baseline",
            str(baseline),
            "--no-log",
        )
    )

    text = baseline.read_text(encoding="utf-8")
    data = json.loads(text)
    assert data["options"]["auth_type"] == "bearer"
    assert ADMIN_TOKEN not in text
    assert EMPLOYEE_TOKEN not in text
    # Authorization is never persisted: a baseline cannot widen the target policy.
    assert "allowed_targets" not in data["options"]
    assert "allow_host" not in data["options"]
    assert "i_am_authorized" not in text


def test_regression_needs_authorization_again_and_then_matches(
    spec_path, fake_api, tmp_path, capsys
):
    baseline = tmp_path / "baseline.json"
    main(
        _scan_args(
            spec_path,
            fake_api,
            "--auth-type",
            "bearer",
            "--allow-host",
            fake_api.target,
            "--i-am-authorized",
            "--save-baseline",
            str(baseline),
            "--no-log",
        )
    )
    capsys.readouterr()
    seen_before = len(fake_api.seen)

    regression_args = [
        "regression",
        "run",
        str(baseline),
        "--identity",
        f"admin:{ADMIN_TOKEN}",
        "--identity",
        f"employee:{EMPLOYEE_TOKEN}",
        "--no-log",
    ]

    # 1) Without re-authorizing: blocked, nothing sent.
    assert main(regression_args) == 4
    assert len(fake_api.seen) == seen_before
    assert "--i-am-authorized" in capsys.readouterr().err

    # 2) Re-authorized: the stored auth type (bearer) is reused and results match.
    code = main([*regression_args, "--allow-host", fake_api.target, "--i-am-authorized"])
    assert code == 0, capsys.readouterr().err
    assert len(fake_api.seen) > seen_before
    assert all(
        h.get("authorization", "").startswith("Bearer ") for h in fake_api.seen[seen_before:]
    )
