"""Scan an API shaped like VAmPI: wrapped responses and different field names.

The fake server mimics what VAmPI really returns:

- ``GET /me`` -> ``{"data": {"username": ...}, "status": "success"}``
- ``GET /books/v1`` -> ``{"Books": [{"book_title": ..., "user": ...}]}``
- ``GET /books/v1/{title}`` -> the book, readable by any valid token (BOLA)
- ``GET /users/v1`` -> ``{"users": [{"username": ..., "email": ...}]}`` (the id is ``username``)

It runs on a random local port, so nothing outside this machine is contacted.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from mantis.cli.main import main

TOKENS = {"alice-token-1": "alice", "bob-token-2": "bob"}
BOOKS = {"bookTitle56": "name1", "bookTitle16": "name2", "bookTitle38": "admin"}

SPEC = {
    "openapi": "3.0.1",
    "info": {"title": "VAmPI-shaped API", "version": "1.0"},
    "paths": {
        "/me": {"get": {"responses": {"200": {"description": "OK"}}}},
        "/books/v1": {"get": {"responses": {"200": {"description": "OK"}}}},
        "/users/v1": {"get": {"responses": {"200": {"description": "OK"}}}},
        "/users/v1/{username}": {
            "get": {
                "parameters": [
                    {
                        "name": "username",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"200": {"description": "OK"}},
            }
        },
        "/books/v1/{book_title}": {
            "get": {
                "parameters": [
                    {
                        "name": "book_title",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"200": {"description": "OK"}},
            }
        },
    },
}


class _Api(ThreadingHTTPServer):
    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    @property
    def target(self) -> str:
        return f"127.0.0.1:{self.server_address[1]}"


class _Handler(BaseHTTPRequestHandler):
    # Name of the owner field in a single book. VAmPI's list says "user"; tests
    # switch this to prove a missing field is reported and not read as "safe".
    book_owner_field = "user"

    def log_message(self, *args) -> None:
        pass

    def _send(self, status: int, body) -> None:
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        auth = self.headers.get("Authorization", "")
        user = TOKENS.get(auth.removeprefix("Bearer "))
        if user is None:
            self._send(401, {"status": "fail", "message": "Invalid token"})
        elif self.path == "/me":
            self._send(
                200,
                {
                    "data": {"admin": False, "email": f"{user}@test.local", "username": user},
                    "status": "success",
                },
            )
        elif self.path == "/books/v1":
            self._send(200, {"Books": [{"book_title": t, "user": u} for t, u in BOOKS.items()]})
        elif self.path.startswith("/books/v1/"):
            title = self.path.rsplit("/", 1)[1]
            if title in BOOKS:
                self._send(
                    200,
                    {"book_title": title, "secret": "s3cret", self.book_owner_field: BOOKS[title]},
                )
            else:
                self._send(404, {"status": "fail", "message": "Book not found!"})
        elif self.path == "/users/v1":
            names = ["name1", "name2", "admin", "alice", "bob"]
            self._send(200, {"users": [{"username": n, "email": f"{n}@mail.com"} for n in names]})
        elif self.path.startswith("/users/v1/"):
            name = self.path.rsplit("/", 1)[1]
            self._send(200, {"username": name, "email": f"{name}@mail.com"})
        else:
            self._send(404, {})


@pytest.fixture
def api():
    server = _Api()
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


def _args(spec_path: Path, api: _Api, *extra: str) -> list[str]:
    return [
        "scan",
        str(spec_path),
        "--identity",
        "alice:alice-token-1",
        "--identity",
        "bob:bob-token-2",
        "--base-url",
        api.base_url,
        "--auth-type",
        "bearer",
        "--allow-host",
        api.target,
        "--i-am-authorized",
        "--max-requests",
        "100",
        "--no-log",
        *extra,
    ]


def test_without_mapping_the_result_is_inconclusive_and_says_why(spec_path, api, capsys):
    code = main(_args(spec_path, api))

    captured = capsys.readouterr()
    assert code == 0
    assert "BOLA_GET" in captured.out
    assert "INCONCLUSIVE" in captured.out
    assert "reason:" in captured.out  # the user is told why, not just the state


def test_with_ownership_mapping_and_id_field_the_bola_is_found(spec_path, api, capsys):
    code = main(
        _args(
            spec_path,
            api,
            "--ownership-field",
            "user=username",
            "--resource-id-field",
            "book_title",
            "--format",
            "json",
        )
    )

    captured = capsys.readouterr()
    assert code == 1, captured.err
    findings = json.loads(captured.out)  # the JSON output is a plain array of findings
    assert len(findings) == len(BOOKS)
    assert {f["identity"] for f in findings} == {"bob"}
    assert {f["operation_path"] for f in findings} == {"/books/v1/{book_title}"}
    assert {f["id"].split("-")[-2] for f in findings} == set(BOOKS)


def test_baseline_remembers_the_mapping_and_regression_matches(spec_path, api, tmp_path, capsys):
    baseline = tmp_path / "baseline.json"
    main(
        _args(
            spec_path,
            api,
            "--ownership-field",
            "user=username",
            "--resource-id-field",
            "book_title",
            "--save-baseline",
            str(baseline),
        )
    )
    options = json.loads(baseline.read_text(encoding="utf-8"))["options"]
    assert options["ownership_fields"] == ["user=username"]
    assert options["resource_id_field"] == "book_title"
    capsys.readouterr()

    code = main(
        [
            "regression",
            "run",
            str(baseline),
            "--identity",
            "alice:alice-token-1",
            "--identity",
            "bob:bob-token-2",
            "--allow-host",
            api.target,
            "--i-am-authorized",
            "--no-log",
        ]
    )
    assert code == 0, capsys.readouterr().err


def test_id_field_defaults_to_the_path_parameter_name(spec_path, api, capsys):
    # No --resource-id-field: the list items are matched on the path parameter
    # name ("book_title"), so the books are still enumerated.
    code = main(_args(spec_path, api, "--ownership-field", "user=username", "--format", "json"))

    captured = capsys.readouterr()
    assert code == 1, captured.err
    findings = json.loads(captured.out)
    assert {f["operation_path"] for f in findings} == {"/books/v1/{book_title}"}
    assert len(findings) == len(BOOKS)


def test_missing_owner_field_is_inconclusive_and_lists_the_fields_seen(
    spec_path, api, capsys, monkeypatch
):
    monkeypatch.setattr(_Handler, "book_owner_field", "owner")

    code = main(_args(spec_path, api, "--ownership-field", "user=username"))

    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert "INCONCLUSIVE" in captured.out
    assert "none of the ownership fields (user)" in captured.out
    assert "owner" in captured.out  # fields seen include the real name
    assert "NOT_FOUND" not in captured.out  # must not pretend the API is safe
    assert "Findings: 0" in captured.out


def test_renaming_the_owner_field_finds_the_bola(spec_path, api, capsys, monkeypatch):
    monkeypatch.setattr(_Handler, "book_owner_field", "owner")

    code = main(_args(spec_path, api, "--ownership-field", "owner=username", "--format", "json"))

    captured = capsys.readouterr()
    assert code == 1, captured.err
    findings = json.loads(captured.out)
    assert {f["operation_path"] for f in findings} == {"/books/v1/{book_title}"}
    assert len(findings) == len(BOOKS)
