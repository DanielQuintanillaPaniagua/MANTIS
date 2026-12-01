# Security Policy

MANTIS is a security testing tool, so flaws in MANTIS itself matter. Thank you for taking the
time to report them responsibly.

## Supported versions

MANTIS is in alpha. Only the latest release receives security fixes.

| Version | Supported |
|---|---|
| 0.1.x (latest) | ✅ |
| older | ❌ |

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Use GitHub's private reporting instead:

1. Go to the repository's **Security** tab.
2. Choose **Report a vulnerability**.
3. Describe the problem and how to reproduce it.

Helpful details: affected version or commit, Python version and OS, the command or
configuration that triggers it, expected versus actual behavior, and the impact you see.

### What to expect

MANTIS is maintained by one person in their spare time, so these are goals, not guarantees:

- An acknowledgement within **7 days**.
- A first assessment (confirmed, needs more information, or not a vulnerability) within
  **14 days**.
- A fix or a mitigation plan for confirmed issues as soon as practical. Reporters are
  credited in the release notes unless they prefer to stay anonymous.

Please give a reasonable amount of time to release a fix before sharing details publicly.

## What counts as a vulnerability in MANTIS

Examples of issues we want to hear about:

- **Target policy bypass.** A way to make MANTIS send requests to a host, port or scheme the
  policy should reject (SSRF-style behavior), including through redirects, IPv6 forms or
  crafted OpenAPI `servers` entries. This includes any way to reach a destination that was not
  named with `--allow-host HOST:PORT`, or to send requests without `--i-am-authorized`.
- **Credential exposure.** API keys or tokens appearing in logs, baselines, reports,
  dashboard pages or error messages.
- **Unsafe parsing.** Crafted OpenAPI files that cause code execution, file reads outside the
  spec (for example through `$ref`), or resource exhaustion.
- **Dashboard flaws.** Authentication or CSRF problems, injection, or any way to run a scan
  that bypasses the **Authorized** target check.
- **Destructive behavior.** Write tests running without a verified reset, or ignoring the
  request budget.

Known limitation, not a vulnerability: the target policy compares host *names* and does not
resolve DNS. Only authorize names whose DNS you control or trust.

Not in scope: findings MANTIS reports about the bundled lab (it is vulnerable on purpose), and
the development settings of the dashboard (`DEBUG = True`, development `SECRET_KEY`), which
are documented as local-only.

## Using MANTIS responsibly

MANTIS must only be used against systems you own or are explicitly authorized to test. If
MANTIS reveals a vulnerability in a third-party system during an authorized test, follow that
organization's disclosure process.
