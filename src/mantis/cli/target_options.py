"""Shared command-line options for choosing targets and credentials.

Used by `mantis scan` and `mantis regression run` so both enforce the same
rules:

- The default target policy only allows the local lab.
- ``--allow-host HOST:PORT`` widens it, one exact destination at a time, and
  is refused unless ``--i-am-authorized`` is also given.
- Authorization is never stored in a baseline file, so every run has to say it
  again. A baseline can therefore not be edited to point MANTIS somewhere new.
"""

from __future__ import annotations

import argparse
import sys
from urllib.parse import urlsplit

from mantis.analysis.authorization import AUTH_TYPES, DEFAULT_API_KEY_HEADER
from mantis.core.config import MantisConfig
from mantis.core.targets import is_loopback_host, parse_target


def add_target_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        metavar="HOST:PORT",
        help=(
            "Also allow requests to this exact host and port (repeatable). "
            "No wildcards. Requires --i-am-authorized. Example: --allow-host staging.example.com:443"
        ),
    )
    parser.add_argument(
        "--i-am-authorized",
        action="store_true",
        help=(
            "Confirm that you own the --allow-host targets or have explicit written "
            "permission to test them."
        ),
    )


def add_auth_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--auth-type",
        choices=AUTH_TYPES,
        default="api-key",
        help=(
            "How identities authenticate: 'api-key' sends the key in a header "
            f"(default {DEFAULT_API_KEY_HEADER}), 'bearer' sends 'Authorization: Bearer <token>'."
        ),
    )
    parser.add_argument(
        "--api-key-header",
        default=DEFAULT_API_KEY_HEADER,
        metavar="NAME",
        help=f"Header that carries the key with --auth-type api-key (default: {DEFAULT_API_KEY_HEADER}).",
    )


def resolve_allowed_targets(allow_hosts: list[str], authorized: bool) -> tuple[str, ...]:
    """Validate --allow-host values and return them normalized as ``host:port``.

    Raises ValueError when a value is malformed or the authorization flag is
    missing.
    """
    if not allow_hosts:
        return ()
    if not authorized:
        raise ValueError(
            "--allow-host needs --i-am-authorized. Only scan systems you own or have "
            "explicit written permission to test."
        )
    normalized: list[str] = []
    for value in allow_hosts:
        host, port = parse_target(value)
        entry = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        if entry not in normalized:
            normalized.append(entry)
    return tuple(normalized)


def redacted_headers_for(header_name: str) -> tuple[str, ...]:
    """Default redacted headers plus the API-key header in use (if custom)."""
    defaults = MantisConfig().redacted_headers
    lowered = header_name.lower()
    return defaults if lowered in defaults else (*defaults, lowered)


def announce_targets(base_url: str, allowed_targets: tuple[str, ...]) -> None:
    """Tell the user, on stderr, what is being widened or sent in the clear."""
    if allowed_targets:
        print(
            "notice: external targets authorized by --i-am-authorized: "
            + ", ".join(allowed_targets),
            file=sys.stderr,
        )
    parts = urlsplit(base_url)
    if parts.scheme == "http" and not is_loopback_host(parts.hostname or ""):
        print(
            f"warning: {base_url} uses plain http. Credentials are sent unencrypted. "
            "Use https for anything that is not on this machine.",
            file=sys.stderr,
        )


TARGET_HINT = (
    "hint: to test another host, pass --base-url, --allow-host HOST:PORT and --i-am-authorized"
)
