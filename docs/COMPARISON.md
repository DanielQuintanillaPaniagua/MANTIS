# MANTIS compared with other tools

MANTIS is **not a replacement** for any of the tools below. It covers a narrow area
(authorization testing driven by several identities) and is far less mature. This page
tries to say honestly where each tool is stronger, and where MANTIS adds something.

Facts about other tools were checked against their public documentation on 2026-11-29.
Projects change, so check their pages before deciding. Where I could not confirm something,
the text says so.

## Summary

| | MANTIS | Schemathesis | RESTler | Autorize |
|---|---|---|---|---|
| Main goal | Authorization flaws across identities (BOLA, BFLA, state skip) | Find bugs by generating test cases from an API schema | Stateful REST API fuzzing: security and reliability bugs | Detect authorization enforcement problems while you browse an app in Burp |
| Input | OpenAPI 3.0/3.1 file + 2 or more identities | OpenAPI, GraphQL, gRPC schema | OpenAPI (Swagger) spec | Live traffic in Burp Suite |
| Approach | Replays the same operations as each identity and compares answers | Schema-driven case generation, stateful workflows from links | Infers producer/consumer dependencies, fuzzes sequences | Replays your requests with a low-privilege session or none |
| Several identities | Core design | Not described in the docs I read (see below) | Optional checker uses an "attacker" user | Yes, several low-privilege users |
| Needs a human driving the app | No | No | No | Yes (you browse) |
| License | GPL-3.0-or-later | MIT | MIT | Not confirmed (check the repository) |
| Maturity | Alpha, 0.2.1, validated on its own lab, a local fake API and (BOLA read only) VAmPI | Widely used, actively released | Research origin at Microsoft, still under development | Widely used in manual pentests |

## Schemathesis

Schemathesis ([repository](https://github.com/schemathesis/schemathesis),
[docs](https://schemathesis.readthedocs.io/)) generates inputs from an API schema to find
server errors, schema mismatches and stateful bugs. Its README lists broken object-level
authorization among the things it looks for, supports several authentication styles, and
lets you add custom checks for your own business rules. Its FAQ documents an `ignored_auth`
check that sends requests without credentials or with invalid ones.

**Stronger than MANTIS:** input generation and edge cases, schema conformance, finding
crashes (500s), GraphQL and gRPC support, and a large user base and ecosystem.

**Where MANTIS differs:** MANTIS is organized around a *matrix of identities* from the start:
every identity runs every operation and the answers are compared. It also looks for
function-level flaws (a low-privilege identity calling a privileged operation) and for
business-flow flaws (a state that should not be reachable). It does no fuzzing at all.

**What I did not verify:** Schemathesis links an "Object-Level Authorization" guide. I did not
read it, so I cannot say how its BOLA check compares with MANTIS's. If you already use
Schemathesis, try its authorization features first.

## RESTler

RESTler ([repository](https://github.com/microsoft/restler-fuzzer)) is a stateful REST API
fuzzer from Microsoft. It reads an OpenAPI spec, infers dependencies between requests
(what one request produces and another consumes) and runs sequences against a service. Its
[checkers](https://github.com/microsoft/restler-fuzzer/blob/main/docs/user-guide/Checkers.md)
include use-after-free, resource hierarchy, leakage, and a *namespace rule* checker that
replays a request as an attacker user. The namespace checker is off by default.

**Stronger than MANTIS:** deep sequence exploration, fuzzing, and finding reliability bugs.
It targets cloud-scale services. Be aware its own documentation warns that its fuzzing mode
can cause outages on fragile services.

**Where MANTIS differs:** MANTIS is much smaller and simpler to run (`pip install`, one
command, local lab). Identities are a first-class input rather than an optional checker, and
results are reported as explicit states (`CONFIRMED`, `NOT_FOUND`, `OMITTED`,
`INCONCLUSIVE`) so "nothing found" is not confused with "not tested". MANTIS also refuses
to touch anything but the allow-listed target and never runs writes without a verified reset.

**Practical note:** RESTler needs .NET and a build step (or Docker) according to its
README. MANTIS is pure Python.

## Autorize

Autorize ([repository](https://github.com/PortSwigger/autorize)) is a Burp Suite extension.
While you browse an application as a privileged user, it replays each request with a
low-privilege session (or none) and labels the result *Bypassed*, *Enforced* or *needs
configuration*. It supports several low-privilege users.

**Stronger than MANTIS:** it works on any web app or API you can proxy, with no spec needed,
and it follows real sessions, cookies and tokens. A human who understands the app steers
it. MANTIS supports an API-key header or a static Bearer token. It cannot log in, refresh tokens or follow cookie sessions.

**Where MANTIS differs:** MANTIS runs unattended from a spec, so it fits in CI and can be
re-run as a regression check (`mantis regression run`). The trade-off is that MANTIS only
tests what the spec describes, while Autorize tests what you actually click.

## When to use which

- You have an OpenAPI spec and want broad bug finding and fuzzing: **Schemathesis** or
  **RESTler**.
- You are doing a manual pentest of an app through a proxy: **Autorize**.
- You want a repeatable, spec-driven check that every role can only do what it should
  (including in CI), with several identities and business-flow checks: **MANTIS**, ideally in
  addition to the above.

## Honest limits of MANTIS

- Validated against its own lab and, partially, against VAmPI (BOLA read only). Not yet run against OWASP crAPI.
- Targets other than the local lab need `--allow-host` and `--i-am-authorized`. Authentication is a static API-key header or Bearer token.
- Detection relies on the API exposing who the caller is (`/me`) and on a reset endpoint.
- Heuristics can flag legitimate broad access. Review every finding.
