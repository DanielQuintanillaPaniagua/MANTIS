"""Ownership field mappings.

An ownership entry says which field of a resource names its owner and where to
find the matching value on the caller's identity.

- ``"branch_id"``: the same field name on both sides (the default style).
- ``"user=username"``: resources carry ``user``, and the caller's identity
  endpoint (``/me``) exposes the same value as ``username``.
"""

from __future__ import annotations


def parse_ownership_field(entry: str) -> tuple[str, str]:
    """Return ``(resource_field, identity_field)`` for an ownership entry.

    Raises ValueError for empty names or more than one ``=``.
    """
    text = entry.strip()
    if text.count("=") > 1:
        raise ValueError(f"invalid ownership field {entry!r}: use RESOURCE_FIELD[=IDENTITY_FIELD]")
    resource_field, _, identity_field = text.partition("=")
    resource_field = resource_field.strip()
    identity_field = identity_field.strip() or resource_field
    if not resource_field or any(ch.isspace() for ch in resource_field + identity_field):
        raise ValueError(f"invalid ownership field {entry!r}: use RESOURCE_FIELD[=IDENTITY_FIELD]")
    return resource_field, identity_field
