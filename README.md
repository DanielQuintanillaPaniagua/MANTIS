<p align="center">
<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0a0a0a,50:2f6b1f,100:0a0a0a&height=220&section=header&text=MANTIS&fontSize=50&fontColor=9be564&desc=API%20Authorization%20Testing&descSize=20&descAlignY=75&animation=fadeIn"/>
</p>

<p align="center">
  <a href="https://github.com/DanielQuintanillaPaniagua/MANTIS/actions/workflows/ci.yml">
    <img src="https://github.com/DanielQuintanillaPaniagua/MANTIS/actions/workflows/ci.yml/badge.svg"/>
  </a>
  <img src="https://img.shields.io/badge/Language-Python%203.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white"/>
  <img src="https://img.shields.io/badge/Spec-OpenAPI%203.0%20%7C%203.1-6BA539?style=for-the-badge&logo=openapiinitiative&logoColor=white"/>
  <img src="https://img.shields.io/badge/Type-API%20Security-2f6b1f?style=for-the-badge"/>
  <img src="https://img.shields.io/badge/License-GPL--v3-blue?style=for-the-badge"/>
  <img src="https://img.shields.io/badge/Version-v0.2.1%20alpha-9be564?style=for-the-badge"/>
</p>

<p align="center">
  <b>Finds the authorization flaws other API scanners miss.</b><br/>
  Give it an OpenAPI spec and two or more identities. It replays every operation as each one and reports who can do what they should not.
</p>

> ⚠️ **Authorized testing only.** Use MANTIS only against systems you own or have explicit written permission to test. See the *Responsible use* section below.

---

<p align="center">

```
  admin     ─┐
              ├─►  same operation, replayed per identity  ─►  compare answers  ─►  findings
  employee  ─┘

        "An identity touching something it does not own is suspicious —
                    and MANTIS proves it with a verified request."
```

</p>

---

## 🦗 The Idea

A praying mantis waits, motionless, and then strikes once, precisely. MANTIS tries to work the same way: few requests, each one with a purpose, and a result you can verify.

Most scanners fuzz inputs. MANTIS asks a different question: **can this identity do something it should not be able to do?** It does this with a matrix of identities, so it fits the flaws that depend on *who* is calling: broken object-level and function-level authorization, and business flows that can be skipped.

---

## 🔍 What it detects

| Type | Meaning | Example in the bundled lab |
|---|---|---|
| **BOLA** (Broken Object Level Authorization) | An identity reads (or, with a reset endpoint, modifies or deletes) an object that belongs to someone else | `employee` of branch S001 reads invoices 3 and 4 of branch S002 |
| **BFLA** (Broken Function Level Authorization) | A low-privilege identity runs an operation reserved for privileged ones | `employee` calls `POST /invoices/{id}/approve` |
| **State skip** | An operation moves a resource to a state the business flow does not allow | An invoice goes from `draft` straight to `approved`, skipping `submitted` |

The detection rules are generic: MANTIS does not know in advance which operation in the lab is vulnerable.

---

## ✨ Features

```bash
✓ OpenAPI 3.0.x / 3.1.x loading into a normalized operation model
✓ Multi-identity authorization matrix (two or more identities)
✓ BOLA on reads, and on PUT / PATCH / DELETE with a verified reset
✓ BFLA and state-skip detection with --sequences
✓ Honest result states: CONFIRMED · NOT_FOUND · OMITTED · INCONCLUSIVE
✓ Fail-closed target policy: allow-list checked before every request
✓ Your own staging API: --allow-host HOST:PORT + --i-am-authorized (no wildcards)
✓ API key header or Bearer token authentication
✓ Request budget, no redirects, redacted evidence log
✓ JSON and Markdown reports (--format)
✓ Baselines and regression runs: still_present · corrected · new
✓ Exit codes ready for CI pipelines
✓ Bundled vulnerable lab (FastAPI + SQLite)
✓ Optional Django dashboard (login required)
✓ Python 3.10 – 3.13 · ruff · mypy · GitHub Actions
✓ GPL v3 — open source, fully auditable
```

---

## 🚀 Installation

MANTIS needs Python 3.10 or newer. The lab (a deliberately vulnerable API) is only available from a source checkout.

```bash
# Clone the repository
git clone https://github.com/DanielQuintanillaPaniagua/MANTIS.git
cd MANTIS

# Create a virtual environment
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1

# Install MANTIS with the lab and the dev tools
pip install -e ".[dev,lab]"
```

---

## 📖 Usage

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

### Commands

| Command | What it does |
|---|---|
| `mantis spec inspect <spec> [--json] [--security]` | Parses a local OpenAPI 3.0.x or 3.1.x file and prints the normalized operations. Sends no HTTP requests. |
| `mantis scan <spec> --identity NAME:KEY ...` | Runs the detectors. Add `--sequences` for BFLA and state skip. Output formats: `--format human\|json\|markdown`. |
| `mantis scan ... --save-baseline FILE` | Saves the expected findings. The baseline stores identity names, never API keys. |
| `mantis regression run <baseline> --identity ...` | Re-runs the scan and compares: `still_present`, `corrected`, `new`. |
| `mantis ping <url>` | Sends one GET and reports the result (useful to check the policy). |

Keys can also come from the environment: `--identity admin` with `MANTIS_KEY_ADMIN` set.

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

---

## 🌐 Scanning your own API (staging or another host)

By default MANTIS only talks to the local lab. To scan an API you own (or have written permission to test) on another host or port, say so explicitly:

```bash
# Tokens come from the environment, so they do not end up in your shell history.
export MANTIS_KEY_ADMIN="<admin token>"          # PowerShell: $env:MANTIS_KEY_ADMIN = "<admin token>"
export MANTIS_KEY_EMPLOYEE="<employee token>"

mantis scan openapi.json \
  --identity admin --identity employee \
  --base-url https://staging.example.com \
  --auth-type bearer \
  --allow-host staging.example.com:443 \
  --i-am-authorized \
  --max-requests 100
```

| Option | What it does |
|---|---|
| `--allow-host HOST:PORT` | Allows this exact host and port, and nothing else. Repeatable. The port is mandatory (`https` is usually `:443`). |
| `--i-am-authorized` | Required with `--allow-host`. It confirms you own the target or have explicit written permission. Without it nothing is sent. |
| `--auth-type bearer` | Sends `Authorization: Bearer <token>`. The default `api-key` sends the key in `X-API-Key`. |
| `--api-key-header NAME` | Header name for `--auth-type api-key` when the API does not use `X-API-Key`. |
| `--ownership-field RESOURCE_FIELD=IDENTITY_FIELD` | Which field names the owner of a resource. Use `owner=username` when resources carry `owner` but `/me` returns `username`. Repeatable. Replaces the built-in list (`branch_id`, `tenant_id`, `organization_id`, `owner_id`, `user_id`). |
| `--resource-id-field NAME` | Field that holds each item's id in list responses (default `id`). If missing, the name of the path parameter is tried next (`/books/{book_title}` -> `book_title`). |

What MANTIS refuses on purpose:
- Wildcards (`*.example.com`), CIDR ranges, URLs and paths: only exact `HOST:PORT`.
- Link-local, multicast and unspecified addresses, which includes the cloud metadata address `169.254.169.254`.
- Remembering the permission: baselines never store allowed hosts or tokens, so `mantis regression run` needs `--allow-host` and `--i-am-authorized` again.
- Following redirects, so a server cannot send MANTIS to another destination.

MANTIS warns you on stderr when the target uses plain `http` outside your own machine, because credentials would travel unencrypted.

If your API wraps its answers (`{"data": {...}}` for `/me`, `{"Books": [...]}` for a list), MANTIS looks one level inside the wrapper. If the owner field has a different name on resources and on `/me`, say so with `--ownership-field` (this is the command that finds the known BOLA in VAmPI; the reason printed under an `INCONCLUSIVE` result lists the field names MANTIS saw):

```bash
mantis scan openapi.json --identity alice --identity bob \
  --base-url http://127.0.0.1:5000 --auth-type bearer \
  --allow-host 127.0.0.1:5000 --i-am-authorized \
  --ownership-field owner=username
```

When a check ends as `INCONCLUSIVE` or `OMITTED`, the scan prints the reason under it, so you can see what to adjust. An `INCONCLUSIVE` result is **not** "no vulnerabilities": it means MANTIS could not verify.

Tokens must already exist: MANTIS does not log in for you yet. Get one token per identity (for example by calling the API's login endpoint yourself) and pass them as shown above.

---

## 🔐 How MANTIS keeps its scans safe

MANTIS is a security tool, so the tool itself is built to fail closed.

```
[spec + identities]
        ↓
  Target policy          ← allow-list checked before every request
        ↓
  Request budget         ← 20 per scan / 20 per minute by default
        ↓
  Replay + compare       ← no redirects, writes only with a verified reset
        ↓
  Redacted evidence      ← API keys masked, response bodies never logged
```

- **Target policy.** The default allows only `127.0.0.1`, `localhost` and `::1` on port `8000`. Anything else is rejected before a packet is sent, unless you authorize that exact `HOST:PORT` (see above). Redirects are never followed. The policy compares the host *name*; it does not resolve DNS, so use targets whose DNS you trust.
- **Request budget.** Defaults are 20 requests per scan and 20 per minute. Raise the first with `--max-requests`.
- **Writes need a way back.** PUT, PATCH and DELETE are only tried when you provide `--reset-endpoint`. After each successful write, MANTIS resets the target and verifies the state was restored. If it cannot, the scan aborts as `INCONCLUSIVE`.
- **Honest results.** Each detector reports `CONFIRMED`, `NOT_FOUND`, `OMITTED` or `INCONCLUSIVE`, so "no findings" is never confused with "not tested".
- **Redacted evidence.** API keys and tokens are masked in the request log. Response bodies are not logged.

---

## 🧭 Limitations

Please read these before relying on MANTIS:

- **Other hosts need explicit authorization.** Use `--allow-host HOST:PORT` with `--i-am-authorized`. The dashboard stays local-only on purpose and cannot scan other hosts.
- **Static credentials only.** Identities authenticate with an API-key header or a Bearer token that you provide. MANTIS does not log in, refresh tokens, or handle cookies or OAuth flows yet.
- **It needs some cooperation from the API.** Scope detection calls an identity endpoint (`/me`, `/users/me` or `/profile`) that exposes an ownership field such as `branch_id`. Write, BFLA and state-skip tests need a reset endpoint.
- **Little third-party validation.** MANTIS found the known BOLA in [VAmPI](https://github.com/erev0s/VAmPI) (3 books readable by another user), but only the read check was run, only against that one API, and it needed `--ownership-field owner=username` to work. [OWASP crAPI](https://github.com/OWASP/crAPI), BFLA and state skip outside the lab, and false positives on a fixed API are still untested. Details in [`docs/validation/MK-009-results.md`](docs/validation/MK-009-results.md). Treat detection quality outside the lab as largely unproven.
- **Heuristics, not proof.** An identity with legitimately broad access (for example a manager of several branches) can look like a BOLA finding. Review every finding.
- **It complements other tools.** See [`docs/COMPARISON.md`](docs/COMPARISON.md) for an honest comparison with Schemathesis, RESTler and Autorize.

---

## 🖥️ Dashboard (optional)

A small Django app runs scans and browses findings from a browser. It is meant for local use.

```bash
pip install -e ".[dashboard]"
cd dashboard
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver 127.0.0.1:8001
```

Open <http://127.0.0.1:8001>, log in, add a target (tick **Authorized**), and start a scan. The bundled settings use a development `SECRET_KEY` and `DEBUG = True`. Do not expose the dashboard to a network.

---

## 📁 Project Structure

```
MANTIS/
│
├── src/mantis/
│   ├── spec/          ← OpenAPI loading and normalized operation model
│   ├── transport/     ← HTTP client, target policy, request budget, evidence log
│   ├── analysis/      ← BOLA, BFLA and state-skip detectors
│   ├── reporting/     ← Human, JSON and Markdown formatters
│   ├── cli/           ← `mantis` commands
│   └── core/          ← Configuration
├── lab/               ← Vulnerable FastAPI + SQLite lab
├── dashboard/         ← Optional Django dashboard
├── examples/openapi/  ← Sample specs
├── baselines/         ← Saved baselines for regression runs
├── tests/             ← Unit and integration tests
├── docs/              ← Milestones, validation plan, comparison, release notes
├── CHANGELOG.md
├── SECURITY.md
└── README.md
```

---

## 🛠️ Development

```bash
pip install -e ".[dev,lab]"
pre-commit install            # optional: ruff on every commit
python -m lab &               # the integration tests talk to the lab on port 8000
pytest
ruff check . && ruff format --check .
mypy
```

The test suite needs the lab running. CI starts it automatically on Python 3.10 to 3.13. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## ⚠️ Responsible use

```
Test only what you own or are explicitly authorized to test.

  ✓ The bundled lab exists so you can practice and validate the tool legally.
  ✓ Write tests are destructive by nature (they send DELETE).
    Run them only where a reset exists and nobody depends on the data.
  ✓ If MANTIS finds a flaw in someone else's system during an authorized test,
    report it through their disclosure process.
  ✓ To report a vulnerability in MANTIS itself, see SECURITY.md.

The author is NOT responsible for any misuse of this software.
```

---

## 📅 Changelog

### v0.2.1 — APIs with wrapped responses, first VAmPI validation (alpha)
- `--ownership-field` and `--resource-id-field` for APIs that name owner or id fields differently
- Wrapped responses (`{"data": ...}`, `{"Books": [...]}`) are read
- Every `INCONCLUSIVE` or `OMITTED` check now prints its reason
- Found the known BOLA in VAmPI (read check only)

### v0.2.0 — External targets and Bearer authentication (alpha)
- `--allow-host HOST:PORT` with `--i-am-authorized` to scan your own staging API
- `--auth-type bearer` and `--api-key-header`
- Target policy now matches exact host and port pairs

### v0.1.0 — First public release (alpha)
- BOLA, BFLA and state-skip detection with a multi-identity matrix
- Fail-closed target policy, request budget and redacted evidence
- Reports, baselines and regression runs
- Vulnerable lab and optional dashboard
- Python 3.10 – 3.13, ruff, mypy and GitHub Actions

Full history from MK-001 to MK-010 in [`CHANGELOG.md`](CHANGELOG.md).

---

## 👨‍💻 Author

**Daniel Quintanilla Paniagua**
Computer Systems & Network Engineering Student — UGB, El Salvador 🇸🇻

<p align="center">
  <a href="https://github.com/DanielQuintanillaPaniagua">
    <img src="https://img.shields.io/badge/GitHub-DanielQuintanillaPaniagua-100000?style=for-the-badge&logo=github&logoColor=white"/>
  </a>
</p>

---

## 📄 License

GNU General Public License v3.0 or later — open source, auditable, yours. See [`LICENSE`](LICENSE).

---

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0a0a0a,50:2f6b1f,100:0a0a0a&height=120&section=footer"/>
</p>
