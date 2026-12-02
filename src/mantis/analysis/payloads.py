"""Helpers for reading JSON bodies that APIs wrap in an envelope.

Many APIs do not return a bare object or list. They answer with
``{"data": {...}, "status": "success"}`` or ``{"Books": [...]}``. These helpers
look one level inside such envelopes. They never guess across several
candidates: when the answer is ambiguous they return ``None`` and the detector
reports the assessment as inconclusive instead of inventing data.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

_LIST_ENVELOPE_KEYS = ("data", "items", "results", "records")


def unwrap_object(data: Any, fields: Iterable[str]) -> dict[str, Any] | None:
    """Return the dict that carries any of ``fields``.

    Looks at the top level first, then inside dict values (one level). Returns
    the original dict when none of them has the fields, and ``None`` when
    ``data`` is not a dict.
    """
    if not isinstance(data, dict):
        return None
    wanted = tuple(fields)
    if any(f in data for f in wanted):
        return data
    holders = [v for v in data.values() if isinstance(v, dict) and any(f in v for f in wanted)]
    if len(holders) == 1:
        return holders[0]
    return data


def unwrap_list(data: Any, _depth: int = 0) -> list[Any] | None:
    """Return the list of items in ``data``, or ``None`` if it is ambiguous.

    Accepts a bare list, ``{"data": [...]}``-style envelopes (``data``, ``items``,
    ``results``, ``records``) and any object that has exactly one list value
    (for example ``{"Books": [...]}``). One level of ``{"data": {"items": [...]}}``
    nesting is also handled.
    """
    if isinstance(data, list):
        return data
    if not isinstance(data, dict):
        return None

    for key in _LIST_ENVELOPE_KEYS:
        value = data.get(key)
        if isinstance(value, list):
            return value
        if isinstance(value, dict) and _depth < 1:  # bounded: never walk deep JSON
            nested = unwrap_list(value, _depth + 1)
            if nested is not None:
                return nested

    lists = [v for v in data.values() if isinstance(v, list)]
    if len(lists) == 1:
        return lists[0]
    return None
