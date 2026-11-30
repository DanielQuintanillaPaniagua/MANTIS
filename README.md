# MANTIS

[![CI](https://github.com/DanielQuintanillaPaniagua/MANTIS/actions/workflows/ci.yml/badge.svg)](https://github.com/DanielQuintanillaPaniagua/MANTIS/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

**MANTIS finds authorization flaws in APIs that other scanners miss.** You give it an
OpenAPI spec and two or more test identities (for example `admin` and `employee`). It replays
the same operations as each identity, compares the answers, and reports where an identity
can do something it should not be able to do.

> ⚠️ **Authorized testing only.** Use MANTIS only against systems you own or have explicit
> written permission to test. See [Responsible use](#responsible-use).

## What it detects

| Type | Meaning | Example in the bundled lab |
|---|---|---|
| **BOLA** (Broken Object Level Authorization) | An identity reads (or, with a reset endpoint, modifies or deletes) an object that belongs to someone else | `employee` of branch S001 reads invoices 3 and 4 of branch S002 |
| **BFLA** (Broken Function Level Authorization) | A low-privilege identity runs an operation reserved for privileged ones | `employee` calls `POST /invoices/{id}/approve` |
| **State skip** | An operation moves a resource to a state the business flow does not allow | An invoice goes from `draft` straight to `approved`, skipping `submitted` |

The detection rules are generic: MANTIS does not know in advance which operation in the lab
is vulnerable. It follows the rule "an identity touching something it does not own is
suspicious" and proves it with a verified request.

## Quick start

MANTIS needs Python 3.10 or newer. The lab (a deliberately vulnerable API) is only available
from a source checkout.

```bash
git clone https://github.com/DanielQuintanillaPaniagua/MANTIS.git
cd MANTIS
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev,lab]"
```

Start the lab in one terminal (it binds to `127.0.0.1:8000` only):

```bash
python -m lab
```

Scan it from another terminal:

```bash
mantis scan examples/openapi/mantis-lab.json \
  --identity admin:lab-admin-key \
  --identity employee:lab-employee-key \
  --sequences \
  --privileged-operations approve \
  --allowed-transition "status:draft->submitted" \
  --allowed-transition "status:submitted->approved" \
  --reset-endpoint /lab/reset \
  --max-requests 300 --no-log
```

Real output (trimmed):

```text
MANTIS :: SCAN

Identities:
  - admin
  - employee
Mode: BOLA + BFLA + state skip
Assessment States:
  - BOLA_GET    : CONFIRMED
  - BOLA_WRITE  : NOT_FOUND
  - BFLA        : CONFIRMED
  - STATE_SKIP  : CONFIRMED

Findings: 5

[HIGH] BOLA-_invoices_{invoice_id}-3-employee
  Type: BOLA
  Operation: GET /invoices/{invoice_id}
  Identity: employee
  Confidence: high
  Summary: employee can access resource 3 outside its scope (branch_id: S001 vs S002)
  Reproduction:
    1. Use identity 'employee'
    2. GET http://127.0.0.1:8000/invoices/3
    3. Expected 403, got 200
...
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan finished, no findings |
| `1` | Findings were reported (also returned on a network error: check stderr) |
| `2` | Invalid command-line usage or configuration |
| `3` | The request budget (`--max-requests`) was exceeded |
| `4` | Spec, log file or target problem (including a target blocked by the policy) |
| `5` | A request was sent but its evidence could not be saved |

Because `1` means "findings", `mantis scan` can gate a CI pipeline directly.

## Commands

| Command | What it does |
|---|---|
| `mantis spec inspect <spec> [--json] [--security]` | Parses a local OpenAPI 3.0.x or 3.1.x file and prints the normalized operations. Sends no HTTP requests. |
| `mantis scan <spec> --identity NAME:KEY ...` | Runs the detectors. Add `--sequences` for BFLA and state skip. Output formats: `--format human\|json\|markdown`. |
| `mantis scan ... --save-baseline FILE` | Saves the expected findings. The baseline stores identity names, never API keys. |
| `mantis regression run <baseline> --identity ...` | Re-runs the scan and compares: `still_present`, `corrected`, `new`. |
| `mantis ping <url>` | Sends one GET and reports the result (useful to check the policy). |

Keys can also come from the environment: `--identity admin` with `MANTIS_KEY_ADMIN` set.

## How MANTIS keeps its scans safe

MANTIS is a security tool, so the tool itself is built to fail closed.

- **Target policy.** Before every request, the destination is checked against an allow-list.
  The default allows only `127.0.0.1`, `localhost` and `::1` on port `8000`.
  Anything else is rejected before a packet is sent. Redirects are never followed.
- **Request budget.** Defaults are 20 requests per scan and 20 per minute. Raise the first
  with `--max-requests`.
- **Writes need a way back.** PUT, PATCH and DELETE are only tried when you provide
  `--reset-endpoint`. After each successful write, MANTIS resets the target and verifies the
  state was restored. If it cannot, the scan aborts as `INCONCLUSIVE`.
- **Honest results.** Each detector reports `CONFIRMED`, `NOT_FOUND`, `OMITTED` or
  `INCONCLUSIVE`, so "no findings" is never confused with "not tested".
- **Redacted evidence.** API keys and tokens are masked in the request log. Response bodies
  are not logged.

## Limitations

Please read these before relying on MANTIS:

- **Local targets only (for now).** The CLI has no option to change the allowed hosts or
  ports, so a scan can only reach `127.0.0.1:8000` unless you change `MantisConfig` in code.
  This is deliberate while the safety model matures, and the main item for the next milestone.
- **Header API-key auth only.** Identities authenticate with an `X-API-Key` header. Bearer
  tokens, JWT, cookies and OAuth flows are not supported yet.
- **It needs some cooperation from the API.** Scope detection calls an identity endpoint
  (`/me`, `/users/me` or `/profile`) that exposes an ownership field such as `branch_id`.
  Write, BFLA and state-skip tests need a reset endpoint.
- **Not validated against third-party targets yet.** The plan to test against
  [VAmPI](https://github.com/erev0s/VAmPI) and [OWASP crAPI](https://github.com/OWASP/crAPI)
  is documented in [`docs/validation/MK-009-results.md`](docs/validation/MK-009-results.md),
  but those runs have not been done. Treat detection quality outside the lab as unproven.
- **Heuristics, not proof.** An identity with legitimately broad access (for example a
  manager of several branches) can look like a BOLA finding. Review every finding.
- **It complements other tools.** See [`docs/COMPARISON.md`](docs/COMPARISON.md).

## Dashboard (optional)

A small Django app runs scans and browses findings from a browser. It is meant for local use.

```bash
pip install -e ".[dashboard]"
cd dashboard
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver 127.0.0.1:8001
```

Open <http://127.0.0.1:8001>, add a target (tick **Authorized**), and start a scan. The
bundled settings use a development `SECRET_KEY` and `DEBUG = True`. Do not expose the
dashboard to a network.

## Development

```bash
pip install -e ".[dev,lab]"
pre-commit install            # optional: ruff on every commit
python -m lab &               # the integration tests talk to the lab on port 8000
pytest
ruff check . && ruff format --check .
mypy
```

The test suite needs the lab running. CI starts it automatically on Python 3.10 to 3.13.
See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Responsible use

- Test only what you own or are explicitly authorized to test.
- The bundled lab exists so you can practice and validate the tool legally.
- Write tests are destructive by nature (they send DELETE). Run them only where a reset
  exists and nobody depends on the data.
- If MANTIS finds a flaw in someone else's system during an authorized test, report it
  through their disclosure process.
- To report a vulnerability in MANTIS itself, see [`SECURITY.md`](SECURITY.md).

## Project status

Version `0.1.0` (alpha). Milestone history is in [`CHANGELOG.md`](CHANGELOG.md).

## License

GNU General Public License v3.0 or later. See [`LICENSE`](LICENSE).
