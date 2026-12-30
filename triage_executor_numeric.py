"""One numeric contract for stored executor ids and byte counts (Slice R2a).

Every id and size read from ``triage_decisions``, ``quarantine_actions`` or
``quarantine_journal`` passes through this module before it is compared,
rendered, or used to touch the filesystem.  A value is trusted only when it is
exactly integral and inside SQLite's signed 64-bit range; text is accepted only
as canonical ASCII digits, and a byte count must also be non-negative.  Booleans,
reals and out-of-range values are refused instead of truncated
(``int(1.5) -> 1``) or raised (``int("abc")``).

Read-only and dependency-free so the platform, purge, and journal layers all
share the same rule.
"""

from __future__ import annotations

from typing import Any

_LIMIT = 2**63  # SQLite stores signed 64-bit integers only.


def int_or_none(value: Any) -> int | None:
    """An exactly integral id inside SQLite's range; text and reals never convert."""
    if isinstance(value, str) and value.isascii():
        text = value.strip()
        try:
            value = int(text) if text.lstrip("-").isdigit() else None
        except ValueError:  # e.g. "--1", or more digits than int() accepts
            return None
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if -_LIMIT <= value < _LIMIT else None


def size_or_none(value: Any) -> int | None:
    """A stored byte count: exactly integral, non-negative and inside SQLite range."""
    number = int_or_none(value)
    return number if number is not None and number >= 0 else None
