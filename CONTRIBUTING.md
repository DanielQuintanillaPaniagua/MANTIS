# Contributing to MANTIS

Thanks for your interest. MANTIS is a small project, so a short, focused pull request is
the easiest to review.

## Before you start

- For anything bigger than a bug fix, open an issue first so we can agree on the approach.
- MANTIS is for **authorized** testing only. Contributions that make it easier to attack
  systems without permission (for example, silently disabling the target policy) will not be
  accepted. Changes that widen what MANTIS may reach must be explicit opt-in.
- Security problems go through [`SECURITY.md`](SECURITY.md), not public issues.

## Setup

```bash
git clone https://github.com/DanielQuintanillaPaniagua/MANTIS.git
cd MANTIS
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev,lab]"
pre-commit install
```

## Checks that must pass

```bash
python -m lab &          # the integration tests use the lab on 127.0.0.1:8000
pytest
ruff check .
ruff format --check .
mypy
```

CI runs the same checks on Python 3.10, 3.11, 3.12 and 3.13. Code must work on Python 3.10:
do not use `enum.StrEnum` directly (use `mantis._compat.StrEnum`) or other 3.11+ features.

## Guidelines

- Add or update a test for every behavior change. Detection logic that the lab cannot
  exercise (for example PUT, PATCH or DELETE) should be covered with `httpx.MockTransport`
  unit tests; see `tests/unit/test_analysis_bola_write.py`.
- Keep detectors generic. A detector must not contain knowledge of the lab.
- Never log or store API keys, tokens or response bodies.
- Update `CHANGELOG.md` under **Unreleased**.
- Commit messages: a short imperative summary line, then details if needed.

## License

By contributing you agree that your contribution is licensed under the project license,
GPL-3.0-or-later.
