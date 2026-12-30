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
_REBIND_REASON = (
    "invalidated: path now refers to a different file; re-triage required"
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


def inode_identifier(stat_result: Any) -> str | None:
    """Return the scanner-compatible ``device:inode`` identity for an lstat."""

    device = getattr(stat_result, "st_dev", None)
    inode = getattr(stat_result, "st_ino", None)
    if device is None or inode is None:
        return None
    return f"{int(device)}:{int(inode)}"


def validate_decision_binding(decision_row: Any, file_row: Any) -> str:
    """Return a refusal reason unless a decision is bound to current content.

    Legacy decisions with ``NULL`` bindings, malformed snapshots, generation
    drift, and any identity-field mismatch all fail closed with an explicit
    reason.  The empty string means the decision binding matches the current
    inventory row.
    """

    raw_generation = _field(decision_row, "source_content_generation")
    raw_identity = _field(decision_row, "source_content_identity")
    if raw_generation is None or raw_identity is None or raw_identity == "":
        return "decision has no content identity binding; re-review required"
    if isinstance(raw_generation, bool):
        return "decision content identity binding is malformed; re-review required"
    try:
        bound_generation = int(raw_generation)
    except (TypeError, ValueError):
        return "decision content identity binding is malformed; re-review required"
    if bound_generation < 1:
        return "decision content identity binding is malformed; re-review required"
    snapshot = parse_content_identity(raw_identity)
    if snapshot is None:
        return "decision content identity binding is malformed; re-review required"
    if snapshot.get("content_generation") != bound_generation:
        return (
            "decision content identity binding is inconsistent; "
            "re-review required"
        )
    try:
        current = content_identity(file_row)
    except (TypeError, ValueError):
        return "inventory content identity is unavailable; re-review required"
    if current["content_generation"] != bound_generation:
        return (
            "decision content generation does not match current inventory; "
            "re-review required"
        )
    for name in CONTENT_IDENTITY_FIELDS:
        if name not in snapshot:
            return (
                "decision content identity binding is incomplete; "
                "re-review required"
            )
        expected = snapshot[name]
        actual = current[name]
        if name in {"size_bytes", "nlink", "content_generation"}:
            if expected is None:
                return (
                    "decision content identity binding is malformed; "
                    "re-review required"
                )
            try:
                expected = int(expected)
            except (TypeError, ValueError):
                return (
                    "decision content identity binding is malformed; "
                    "re-review required"
                )
        if expected != actual:
            return (
                "decision content identity no longer matches current inventory "
                f"({name}); re-review required"
            )
    return ""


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


def reset_rebound_decision(
    connection: sqlite3.Connection,
    file_id: int,
    *,
    now_iso: str | None = None,
) -> int:
    """Return a rebound path's decision to triage for the file now at that path.

    The row no longer describes the file at this path, so an ``operator`` or
    ``llm`` approval must not survive either: every status and every source is
    reset to an unbound rule decision.  What was really quarantined stays
    recorded in ``quarantine_actions`` and ``quarantine_journal``.
    """

    timestamp = now_iso or utc_now_iso()
    cursor = connection.execute(
        "UPDATE triage_decisions SET "
        "verdict = 'unassigned', confidence = 0.0, status = 'pending', "
        "decision_source = 'rule', category = NULL, group_id = NULL, "
        "target_type = NULL, source_content_generation = NULL, "
        "source_content_identity = NULL, "
        "reason = CASE "
        "WHEN reason IS NULL OR reason = '' THEN ? "
        "WHEN instr(reason, ?) > 0 THEN reason "
        "ELSE reason || ' | ' || ? END, "
        "updated_at = ? "
        "WHERE file_id = ?",
        (_REBIND_REASON, _REBIND_REASON, _REBIND_REASON, timestamp, int(file_id)),
    )
    return max(0, cursor.rowcount)
