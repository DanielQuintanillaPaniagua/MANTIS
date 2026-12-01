"""Parsing and validation of explicitly allowed targets (``HOST:PORT``).

MANTIS only talks to the local lab by default. A user can widen that with
``--allow-host HOST:PORT``, so this module is deliberately strict. It fails
closed: anything that is not an exact host and port is rejected instead of
being guessed.

Rejected on purpose:
- wildcards (``*.example.com``) and CIDR ranges (``10.0.0.0/8``);
- URLs, paths, credentials and whitespace (only ``HOST:PORT`` is accepted);
- a missing port (the user must say which port is authorized);
- unspecified (``0.0.0.0``), multicast and link-local addresses. The link-local
  range includes the cloud metadata endpoint ``169.254.169.254``.
"""

from __future__ import annotations

import ipaddress
import re

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_BRACKETED_IPV6_RE = re.compile(r"^\[([0-9a-fA-F:.]+)\]:(\d{1,5})$")

_EXAMPLE = "staging.example.com:443"


def parse_target(spec: str) -> tuple[str, int]:
    """Parse ``HOST:PORT`` (or ``[IPV6]:PORT``) into a normalized ``(host, port)``.

    Raises ValueError with a message that says what to change.
    """
    text = spec.strip()
    if not text:
        raise ValueError(f"empty target. Use HOST:PORT, for example {_EXAMPLE}")
    if any(ch.isspace() for ch in text):
        raise ValueError(f"target {spec!r} must not contain whitespace")
    if "*" in text or "?" in text:
        raise ValueError(f"target {spec!r}: wildcards are not allowed, list each HOST:PORT")
    if "://" in text or "/" in text or "@" in text:
        raise ValueError(
            f"target {spec!r}: give only HOST:PORT, not a URL, path or credentials "
            f"(for example {_EXAMPLE})"
        )

    ipv6 = _BRACKETED_IPV6_RE.match(text)
    if ipv6:
        host_text, port_text = ipv6.group(1), ipv6.group(2)
    else:
        if text.count(":") > 1:
            raise ValueError(f"target {spec!r}: write IPv6 addresses as [addr]:port")
        if ":" not in text:
            raise ValueError(
                f"target {spec!r} needs an explicit port. Use HOST:PORT, for example {_EXAMPLE}"
            )
        host_text, _, port_text = text.rpartition(":")

    if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
        raise ValueError(f"target {spec!r}: port must be a number from 1 to 65535")
    port = int(port_text)

    host = _validate_host(host_text.lower(), spec)
    return host, port


def _validate_host(host: str, original: str) -> str:
    if not host:
        raise ValueError(f"target {original!r}: empty host")

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not _HOSTNAME_RE.match(host):
            raise ValueError(f"target {original!r}: {host!r} is not a valid host name") from None
        return host

    if address.is_unspecified:
        raise ValueError(f"target {original!r}: the unspecified address is not allowed")
    if address.is_multicast:
        raise ValueError(f"target {original!r}: multicast addresses are not allowed")
    if address.is_link_local:
        raise ValueError(
            f"target {original!r}: link-local addresses are not allowed "
            "(this range includes the cloud metadata service)"
        )
    return str(address)


def is_loopback_host(host: str) -> bool:
    """True for ``localhost`` and loopback IP addresses (127.0.0.0/8, ::1)."""
    host = host.lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False
