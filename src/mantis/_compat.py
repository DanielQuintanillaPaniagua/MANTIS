"""Compatibility helpers for Python 3.10+.

`enum.StrEnum` was added in Python 3.11. On 3.10 we provide an equivalent
so that `str(member)` and f-strings return the member's value on every
supported Python version.
"""

from __future__ import annotations

import sys

if sys.version_info >= (3, 11):
    from enum import StrEnum
else:  # pragma: no cover - exercised only on Python 3.10
    from enum import Enum

    class StrEnum(str, Enum):
        """Minimal backport of enum.StrEnum (Python 3.11+)."""

        def __str__(self) -> str:
            return str(self.value)

        def __format__(self, format_spec: str) -> str:
            return str(self.value).__format__(format_spec)


__all__ = ["StrEnum"]
