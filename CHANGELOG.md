# Changelog

All notable changes to MANTIS are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/) (pre-1.0: minor versions may change behavior).

Each project milestone is named `MK-NNN`. Dates are shown where they were recorded in the
milestone documents under `docs/mk-series/`.

## [0.2.1] - APIs with wrapped responses, first VAmPI validation

### Added
- `--ownership-field RESOURCE_FIELD=IDENTITY_FIELD` and `--resource-id-field NAME`, for APIs
  where the owner field has a different name on resources and on `/me`, or where list items
  use another id field. Both are saved in baselines (not secret).
- Responses wrapped in an envelope are read one level deep: `{"data": {...}}`, and lists such as
  `{"Books": [...]}`, `data`, `items`, `results`, `records`. Ambiguous wrappers are not guessed.
- The scan output shows the reason under any check that ends `INCONCLUSIVE` or `OMITTED`.
- List ids are read from `--resource-id-field`, then from the path parameter name, then `id`,
  so one setting no longer breaks collections that name their id differently.
- Tests: wrapped payloads, ownership mapping, and end-to-end scans against a fake API shaped
  like VAmPI.

### Fixed
- When both identities could read a resource but its body had no ownership field, the BOLA check
  could end as "no findings". It now ends `INCONCLUSIVE` and the reason lists the fields seen.
- The reason for an `INCONCLUSIVE` BOLA check names the operations that could not be
  enumerated, and one operation failing no longer hides the rest.
- `detect_state_skip` and the BOLA detectors had two copies of the list-reading code; there is
  now one.

### Validation
- Against a local VAmPI (`vulnerable=1`), MANTIS found its known BOLA on books: 3 findings, with
  `--ownership-field owner=username`. Only the read check was run. Details and limits in
  `docs/validation/MK-009-results.md`.

### Known issues
- Not yet validated against OWASP crAPI, BFLA or state skip outside the lab, nor for false
  positives on a fixed API (`vulnerable=0`).
- MANTIS does not log in or refresh tokens: provide one static credential per identity.
- `mantis scan` returns exit code `1` both for findings and for a network error.

## [0.2.0] - External targets and Bearer authentication

### Added
- `--allow-host HOST:PORT` (repeatable) to scan a host or port other than the local lab. It
  requires `--i-am-authorized`; without it nothing is sent. The same pair of options exists
  on `mantis regression run`.
- `--auth-type bearer` sends `Authorization: Bearer <token>`. `--api-key-header NAME` sets the
  header for the default `api-key` type.
- Warnings on stderr for plain `http` outside the local machine, and a notice listing the
  authorized targets.
- `mantis.core.targets`: strict `HOST:PORT` parsing shared by the config and the CLI.
- Tests: target parsing, policy, identity authentication, and end-to-end scans against a
  fake API on a random local port (blocked by default, Bearer header sent, tokens redacted
  in the evidence log and absent from baselines).

### Changed
- The target policy matches exact `(host, port)` pairs for authorized targets. Allowing
  `staging.example.com:443` does not open any other port, subdomain or local address.
- Baselines record `auth_type` and `api_key_header` (not secret). They never record allowed
  hosts or tokens, so `mantis regression run` needs `--allow-host` and `--i-am-authorized`
  again. Baselines created with 0.1.0 keep working (they default to `api-key`).

### Security
- Rejected on purpose: wildcards, CIDR ranges, URLs, missing ports, and link-local,
  multicast and unspecified addresses (this includes the cloud metadata address
  `169.254.169.254`).
- Credentials and header names containing line breaks or invalid characters are rejected
  (header injection).
- The dashboard is unchanged: it stays local-only and cannot scan other hosts.
- The policy compares host names and does not resolve DNS.

### Known issues
- MANTIS does not log in or refresh tokens: provide one static credential per identity.
- Still not validated against VAmPI and OWASP crAPI.
- `mantis scan` returns exit code `1` both for findings and for a network error.

## [0.1.0] - First public release (MK-010)

### Added
- Python 3.10 to 3.13 support (`requires-python >=3.10`), with a `StrEnum` compatibility
  layer in `mantis._compat`.
- `mantis` console script (`pip install .` provides the `mantis` command).
- Ruff (lint and format) and mypy configuration in `pyproject.toml`, plus a pre-commit setup.
- GitHub Actions: lint, type check, tests on Python 3.10 to 3.13 against a live lab,
  dashboard check, and package build.
- Release workflow that builds the package and attaches it to a GitHub Release.
- `README.md`, `SECURITY.md`, `CONTRIBUTING.md` and this changelog.
- `docs/COMPARISON.md`: honest comparison with Schemathesis, RESTler and Autorize.
- Optional extras: `dev`, `lab` and `dashboard`.
- Unit tests for BOLA on write operations (`tests/unit/test_analysis_bola_write.py`).

### Fixed
- `detect_bola_write` raised `NameError` on any spec with a PUT, PATCH or DELETE operation
  (`_derive_read_path` was only defined in another module). The lab has no write
  operations, so no test caught it.
- BOLA write detection always ended as `INCONCLUSIVE` on real APIs: the post-write state
  check compared non-string JSON values (ids, numbers, booleans) as strings.
- The lab returned HTTP 500 on a fresh checkout because the database was never created, and
  `/lab/reset` could not repair it. The lab now creates and seeds its database on startup.
- The lab returned intermittent HTTP 500 errors (SQLite connection used across threads),
  which made scans and tests flaky.
- `mantis regression run` and the dashboard scan service called the detectors with an old
  signature and failed on every run.
- State-skip detection called the reset endpoint with the limited test identity and
  returned `INCONCLUSIVE`; it now resets with the privileged identity.
- The dashboard did not pass `reset_endpoint` to the engine, so BFLA and state skip were
  never run from the web UI.
- Dashboard sidebar highlighted the wrong item (several apps share the URL name `list`);
  the login page was missing its fonts, icons and viewport tag.
- **Security:** the dashboard views to create, edit and delete targets and to download
  reports did not require login. They now use `@login_required`, with tests.
- Dashboard logout is now a POST with CSRF protection (a GET logout returns 405 in Django 5).
- `mantis scan` accepted a single identity; it again requires at least two.
- BOLA finding details now include the ownership mismatch.
- Removed UTF-8 BOMs from source files and fixed all lint and type errors.

### Known issues (as of 0.1.0; the first two are resolved in 0.2.0)
- The CLI cannot change the allowed target hosts or ports (default `127.0.0.1:8000`).
- Authentication is limited to the `X-API-Key` header.
- External validation against VAmPI and OWASP crAPI has not been run yet.
- `mantis scan` returns exit code `1` both for findings and for a network error.

## MK-009 - Detection expansion
- Multi-identity authorization matrix (more than two identities).
- BOLA detection for PUT, PATCH and DELETE, only with a verified reset.
- Contextual severity and confidence on findings.
- Validation plan and script for VAmPI and crAPI (not executed yet).

## MK-008 - Dashboard / Mission Control (2026-11-10)
- Django dashboard to manage targets, run scans and browse findings and reports.

## MK-007 - Evidence & Regression (2026-11-05)
- Findings export as JSON and Markdown (`--format`).
- Baselines (`--save-baseline`, without API keys) and `mantis regression run`
  (`still_present`, `corrected`, `new`).

## MK-006 - Sequence Engine (2026-11-02)
- BFLA detection with `--privileged-operations`.
- State-skip detection with `--sequences` and `--allowed-transition`.
- Assessment states: `CONFIRMED`, `NOT_FOUND`, `OMITTED`, `INCONCLUSIVE`.

## MK-005 - First Finding (2026-10-31)
- `mantis scan` with generic BOLA detection, with zero false positives on the lab.

## MK-004 - Spec Engine (2026-10-30)
- Local OpenAPI 3.0.x and 3.1.x loading into a normalized operation model
  (`mantis spec inspect`). Sends no HTTP requests.

## MK-003 - HTTP Core (security review MK-003.1: 2026-10-25)
- HTTP client with target policy, request budget, redacted evidence log and no redirects.
- MK-003.1: fixes from a security review, with no new features.

## MK-002 - Local vulnerable API lab
- FastAPI and SQLite lab simulating a two-branch invoicing system with three planted flaws
  (BOLA, BFLA, state skip), bound to `127.0.0.1`.

## MK-001 - Foundation
- Project structure, configuration and CLI skeleton.
