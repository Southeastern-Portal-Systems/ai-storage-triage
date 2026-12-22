"""Durable file-content identity binding for inventory and decisions (Phase 7A.14).

Phase 7A.14 adds a monotonic ``content_generation`` per file row and a nullable
decision snapshot (``source_content_generation`` / ``source_content_identity``).
Every scan-detected change bumps the generation and invalidates pending decisions
for prior content.  Decision writers record the current file identity snapshot so
execution can refuse stale approvals instead of comparing against refreshed
inventory metadata.  Legacy decision rows keep ``NULL`` bindings and therefore
remain fail-closed/unbound.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from typing import Any

from triage_schema import utc_now_iso

CONTENT_IDENTITY_FIELDS: tuple[str, ...] = (
    "drive_serial",
    "rel_path",
    "abs_path",
    "size_bytes",
    "mtime_utc",
    "ctime_utc",
    "inode_id",
    "nlink",
    "full_hash",
    "content_generation",
)

_INVALIDATION_REASON = (
    "invalidated: file content changed since decision; re-review required"
)


def _field(row: Any, name: str) -> Any:
    if isinstance(row, Mapping):
        return row.get(name)
    try:
        return row[name]
    except (IndexError, KeyError, TypeError):
        return getattr(row, name, None)


def content_generation(row: Any) -> int:
    """Return a row's positive durable content generation."""

    raw = _field(row, "content_generation")
    if raw is None:
        raise ValueError("file row has no content_generation")
    generation = int(raw)
    if generation < 1:
        raise ValueError("file content_generation must be >= 1")
    return generation


def content_identity(row: Any) -> dict[str, Any]:
    """Build the canonical content-identity snapshot for one inventory row."""

    identity: dict[str, Any] = {}
    for name in CONTENT_IDENTITY_FIELDS:
        value = _field(row, name)
        if name in {"size_bytes", "nlink", "content_generation"} and value is not None:
            value = int(value)
        identity[name] = value
    if identity["content_generation"] is None:
        raise ValueError("file row has no content_generation")
    if identity["content_generation"] < 1:
        raise ValueError("file content_generation must be >= 1")
    return identity


def decision_binding(row: Any) -> tuple[int, str]:
    """Return ``(generation, canonical_json_snapshot)`` for a decision writer."""

    identity = content_identity(row)
    generation = int(identity["content_generation"])
    snapshot = json.dumps(
        identity,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return generation, snapshot


def parse_content_identity(value: Any) -> dict[str, Any] | None:
    """Parse a stored snapshot, returning ``None`` when missing or malformed."""

    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed


def invalidate_stale_decisions(
    connection: sqlite3.Connection,
    file_id: int,
    new_generation: int,
    *,
    now_iso: str | None = None,
) -> int:
    """Return pending decisions for ``file_id`` to review after a content change.

    Only pending decisions are touched; applied/blocked/dismissed rows remain
    immutable audit history.  The prior source-content snapshot is retained so the
    mismatch stays auditable, while the decision itself is never silently approved.
    """

    timestamp = now_iso or utc_now_iso()
    cursor = connection.execute(
        "UPDATE triage_decisions SET "
        "verdict = 'review', confidence = 0.0, "
        "reason = CASE "
        "WHEN reason IS NULL OR reason = '' THEN ? "
        "WHEN instr(reason, ?) > 0 THEN reason "
        "ELSE reason || ' | ' || ? END, "
        "updated_at = ? "
        "WHERE file_id = ? AND status = 'pending' "
        "AND (source_content_generation IS NULL OR source_content_generation <> ?)",
        (
            _INVALIDATION_REASON,
            _INVALIDATION_REASON,
            _INVALIDATION_REASON,
            timestamp,
            int(file_id),
            int(new_generation),
        ),
    )
    return max(0, cursor.rowcount)
