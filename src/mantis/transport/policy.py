"""Target policy: which destinations MANTIS is allowed to hit.

Without this, a buggy engine could send requests to internal services
(SSRF). This is a safety layer, not a feature. It must fail closed.

Default policy: only the local lab (127.0.0.1:8000, localhost:8000, ::1:8000).
Anything else is rejected before the request is sent.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from mantis.core.config import MantisConfig
from mantis.core.targets import parse_target


class TargetNotAllowed(Exception):
    """Raised when a URL is not permitted by the target policy."""


@dataclass(frozen=True)
class TargetPolicy:
    """Validates whether a URL is allowed by MantisConfig.

    Checks, in order:
    - scheme is in allowed_schemes
    - host is in allowed_hosts (case-insensitive)
    - port is in allowed_ports

    Missing port is inferred from the scheme (80 for http, 443 for https).
    Empty scheme or host is rejected.
    """

    allowed_schemes: tuple[str, ...]
    allowed_hosts: tuple[str, ...]
    allowed_ports: tuple[int, ...]
    # Explicitly authorized (host, port) pairs. They are matched as pairs and
    # never widen allowed_hosts or allowed_ports.
    allowed_targets: tuple[tuple[str, int], ...] = ()

    @classmethod
    def from_config(cls, config: MantisConfig) -> TargetPolicy:
        return cls(
            allowed_schemes=config.allowed_schemes,
            allowed_hosts=config.allowed_hosts,
            allowed_ports=config.allowed_ports,
            allowed_targets=tuple(parse_target(t) for t in config.allowed_targets),
        )

    def check(self, url: str) -> None:
        """Raise TargetNotAllowed if the URL is not permitted."""
        parts = urlsplit(url)

        scheme = parts.scheme.lower()
        if not scheme or scheme not in self.allowed_schemes:
            raise TargetNotAllowed(
                f"Scheme '{scheme}' is not allowed. Allowed: {self.allowed_schemes}"
            )

        host = (parts.hostname or "").lower()
        explicit_hosts = {h for h, _ in self.allowed_targets}
        if not host or (host not in self.allowed_hosts and host not in explicit_hosts):
            raise TargetNotAllowed(
                f"Host '{host}' is not allowed. Allowed: "
                f"{self.allowed_hosts + tuple(sorted(explicit_hosts))}"
            )

        port = parts.port
        if port is None:
            port = 443 if scheme == "https" else 80

        if host in self.allowed_hosts and port in self.allowed_ports:
            return
        if (host, port) in self.allowed_targets:
            return
        raise TargetNotAllowed(
            f"Port {port} is not allowed for host '{host}'. "
            f"Allowed ports: {self.allowed_ports}, explicit targets: "
            f"{[f'{h}:{p}' for h, p in self.allowed_targets]}"
        )
