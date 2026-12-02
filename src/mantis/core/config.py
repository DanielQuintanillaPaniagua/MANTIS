from dataclasses import dataclass

from mantis.core.ownership import parse_ownership_field
from mantis.core.targets import parse_target


@dataclass(frozen=True)
class MantisConfig:
    """Basic runtime configuration for MANTIS."""

    timeout_seconds: float = 5.0
    max_requests: int = 20
    requests_per_minute: int = 20

    redacted_headers: tuple[str, ...] = (
        "authorization",
        "x-api-key",
        "cookie",
        "set-cookie",
        "proxy-authorization",
    )
    redacted_query_params: tuple[str, ...] = (
        "api_key",
        "token",
        "access_token",
        "key",
        "secret",
        "password",
    )

    allowed_schemes: tuple[str, ...] = ("http", "https")
    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "::1")
    allowed_ports: tuple[int, ...] = (8000,)
    # Extra destinations the user explicitly authorized, as exact "HOST:PORT"
    # strings. Each pair is allowed on its own: allowing "staging.example.com:443"
    # does not open any other port or host.
    allowed_targets: tuple[str, ...] = ()
    max_spec_size_bytes: int = 10_000_000

    # Each entry is "FIELD" or "RESOURCE_FIELD=IDENTITY_FIELD" (see core/ownership.py).
    ownership_fields: tuple[str, ...] = (
        "branch_id",
        "tenant_id",
        "organization_id",
        "owner_id",
        "user_id",
    )
    state_fields: tuple[str, ...] = (
        "status",
        "state",
        "phase",
    )
    privileged_operations: tuple[str, ...] = ()
    allowed_transitions: tuple[str, ...] = ()

    # Campos de MK-008.1 / MK-009
    max_identities: int = 5
    identity_endpoints: tuple[str, ...] = ("/me", "/users/me", "/profile")
    resource_id_field: str = "id"
    reset_endpoint: str | None = None

    def __post_init__(self) -> None:
        import math

        for target in self.allowed_targets:
            parse_target(target)  # raises ValueError on anything that is not HOST:PORT

        if not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be a finite number greater than zero")

        if self.max_requests < 1:
            raise ValueError("max_requests must be at least 1")

        if self.requests_per_minute < 1:
            raise ValueError("requests_per_minute must be at least 1")
        if self.max_spec_size_bytes < 1:
            raise ValueError("max_spec_size_bytes must be at least 1")
        if not self.ownership_fields:
            raise ValueError("ownership_fields must not be empty")
        for entry in self.ownership_fields:
            parse_ownership_field(entry)  # raises ValueError for malformed entries
        if not self.state_fields:
            raise ValueError("state_fields must not be empty")
        if not self.resource_id_field:
            raise ValueError("resource_id_field must not be empty")
        if self.max_identities < 1:
            raise ValueError("max_identities must be at least 1")
        # privileged_operations can be empty; no validation needed.
        # It is a user-provided list of path substrings.
