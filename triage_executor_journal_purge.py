"""Purge-specific journal reconciliation and audit finalization helpers."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterable
from typing import Any

import triage_guardrails as guardrails
import triage_identity as content_identity
import triage_schema as schema

from triage_executor_journal_records import (
    _action_matches_journal,
    _journal_item_from_row,
    _mark_journal_needs_operator,
    _mark_journal_terminal,
    _observe_journal_path,
    _reconcile_action_hash,
    _stored_action_hash,
    _verify_journal_file,
)
from triage_executor_models import JournalReconciliationItem, _clean_reason
from triage_executor_numeric import size_or_none as _size_or_none
from triage_executor_platform import _int_or_none


def _linked_decision(
    connection: sqlite3.Connection, move_row: sqlite3.Row, file_id: int
) -> tuple[sqlite3.Row | None, tuple[str, str, int | None] | None]:
    """The move journal's decision row, or the ``ambiguous`` refusal for it."""
    move_decision_id = _int_or_none(move_row["decision_id"])
    if move_decision_id is None:
        detail = (
            "move journal has no linked decision for content identity"
            if move_row["decision_id"] is None
            else "move journal decision id is malformed"
        )
        return None, ("ambiguous", detail, int(file_id))
    decision = connection.execute(
        "SELECT * FROM triage_decisions WHERE decision_id = ?", (move_decision_id,)
    ).fetchone()
    if decision is None:
        return (
            None,
            ("ambiguous", "linked decision for content identity is missing", int(file_id)),
        )
    return decision, None


def _purge_file_inventory_scope(
    connection: sqlite3.Connection,
    action: sqlite3.Row,
    *,
    journal_file_id: int | None = None,
) -> tuple[str, str, int | None]:
    """Classify how finalizing a purge may update the linked inventory row.

    Returns ``(scope, detail, file_id)`` where ``scope`` is one of:

    * ``none`` — there is no inventory row to update.
    * ``mark_missing`` — the row still matches the purged action's bound
      content identity/generation and is still quarantined.
    * ``preserve`` — the row is no longer quarantined (for example a rescan
      reactivated it for replacement content), or a valid binding shows the
      row describes different content; leave it untouched.
    * ``ambiguous`` — the action's content binding cannot be resolved safely;
      operator review is required rather than guessing.

    The binding comes from the move journal's linked decision snapshot
    (``source_content_generation`` / ``source_content_identity``) and is
    cross-checked against the action's stored SHA-256 before comparing with
    the current inventory row. A scope is resolved only when the action has
    exactly one completed ``move`` entry, so an action from before the journal
    is never finalized.
    """

    action_file_id = _int_or_none(action["file_id"])
    if (
        action_file_id is not None
        and journal_file_id is not None
        and action_file_id != int(journal_file_id)
    ):
        return (
            "ambiguous",
            "purge journal file_id does not match the linked quarantine action",
            None,
        )
    file_id = action_file_id if action_file_id is not None else journal_file_id
    move_rows = connection.execute(
        "SELECT * FROM quarantine_journal "
        "WHERE operation = 'move' AND action_id = ? ORDER BY journal_id",
        (int(action["action_id"]),),
    ).fetchall()
    if len(move_rows) != 1:
        return (
            "ambiguous",
            "cannot resolve a unique move journal for this quarantine action",
            None if file_id is None else int(file_id),
        )
    move_row = move_rows[0]
    if file_id is None:
        return "none", "", None
    file_row = connection.execute(
        "SELECT * FROM files WHERE file_id = ?", (int(file_id),)
    ).fetchone()
    if file_row is None:
        return "none", "", int(file_id)
    if str(file_row["status"]) != "quarantined":
        # A rescan reactivates the same file_id for replacement content at the
        # original path (status becomes active and the generation is bumped).
        # Never let finalizing an old purge clobber that row.
        return (
            "preserve",
            f"inventory row status is {file_row['status']}; "
            "preserving current inventory status",
            int(file_id),
        )

    if move_row["file_id"] is not None and _int_or_none(move_row["file_id"]) != int(file_id):
        return (
            "ambiguous",
            "move journal file_id does not match the linked quarantine action",
            int(file_id),
        )
    decision, refusal = _linked_decision(connection, move_row, file_id)
    if refusal is not None:
        return refusal
    if _int_or_none(decision["file_id"]) != int(file_id):
        return (
            "ambiguous",
            "linked decision belongs to a different inventory row",
            int(file_id),
        )
    raw_generation = decision["source_content_generation"]
    raw_identity = decision["source_content_identity"]
    if (
        raw_generation is None
        or isinstance(raw_generation, bool)
        or not isinstance(raw_identity, str)
        or not raw_identity
    ):
        return (
            "ambiguous",
            "linked decision has no usable content identity binding",
            int(file_id),
        )
    bound_generation = _int_or_none(raw_generation)
    if bound_generation is None or bound_generation < 1:
        return (
            "ambiguous",
            "linked decision content identity binding is malformed",
            int(file_id),
        )
    snapshot = content_identity.parse_content_identity(raw_identity)
    if snapshot is None:
        return (
            "ambiguous",
            "linked decision content identity snapshot is inconsistent",
            int(file_id),
        )
    for name in content_identity.CONTENT_IDENTITY_FIELDS:
        if name not in snapshot:
            return (
                "ambiguous",
                "linked decision content identity snapshot is incomplete",
                int(file_id),
            )
    for name in ("size_bytes", "nlink", "content_generation"):
        try:
            snapshot[name] = content_identity.identity_number(name, snapshot[name])
        except ValueError:
            return (
                "ambiguous",
                "linked decision content identity snapshot is malformed",
                int(file_id),
            )
    if snapshot["content_generation"] != bound_generation:
        return (
            "ambiguous",
            "linked decision content identity snapshot is inconsistent",
            int(file_id),
        )
    stored_sha, _ = _stored_action_hash(
        action, action_label="linked quarantine action"
    )
    snapshot_hash = snapshot.get("full_hash")
    if (
        stored_sha is not None
        and isinstance(snapshot_hash, str)
        and snapshot_hash.strip().lower() != stored_sha
    ):
        return (
            "ambiguous",
            "quarantine action hash does not match the bound decision identity",
            int(file_id),
        )
    action_size = _size_or_none(action["size_bytes"])
    if action["size_bytes"] is not None and action_size is None:
        return (
            "ambiguous",
            "quarantine action size is malformed",
            int(file_id),
        )
    if action_size is not None and action_size != snapshot["size_bytes"]:
        return (
            "ambiguous",
            "quarantine action size does not match the bound decision identity",
            int(file_id),
        )
    try:
        current = content_identity.content_identity(file_row)
    except (TypeError, ValueError):
        return (
            "ambiguous",
            "current inventory content identity is unavailable",
            int(file_id),
        )
    if current["content_generation"] != bound_generation:
        return (
            "preserve",
            "inventory row content generation changed; preserving replacement inventory",
            int(file_id),
        )
    for name in content_identity.CONTENT_IDENTITY_FIELDS:
        if current[name] != snapshot[name]:
            return (
                "preserve",
                "inventory row no longer matches quarantined content; "
                "preserving replacement inventory",
                int(file_id),
            )
    return "mark_missing", "", int(file_id)

def _reconcile_purge_entry(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
    validated: dict[str, Any],
    *,
    now_iso: str,
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: guardrails.GuardrailPolicy | None,
) -> JournalReconciliationItem:
    action = connection.execute(
        "SELECT * FROM quarantine_actions WHERE action_id = ?",
        (int(row["action_id"]),)
        if row["action_id"] is not None
        else (-1,),
    ).fetchone()
    if action is None:
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="missing_action",
            detail="linked quarantine action is missing",
            now_iso=now_iso,
        )
    if not _action_matches_journal(action, validated):
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="metadata_mismatch",
            detail="linked quarantine action paths do not match the journal",
            now_iso=now_iso,
        )
    if str(action["status"]) != "quarantined":
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="action_state_conflict",
            detail="linked quarantine action is no longer quarantined",
            now_iso=now_iso,
        )
    _, hash_conflict, hash_detail = _reconcile_action_hash(action, row)
    if hash_conflict:
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state=hash_conflict,
            detail=hash_detail,
            now_iso=now_iso,
        )

    source_state = _observe_journal_path(
        validated["quarantine"], extra_deny=extra_deny, policy=policy
    )
    if source_state.state == "offline":
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="drive_offline",
            detail=source_state.reason,
            now_iso=now_iso,
        )
    if source_state.state == "unsafe":
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="path_unsafe",
            detail=source_state.reason,
            now_iso=now_iso,
        )
    if source_state.state == "present":
        verified, why = _verify_journal_file(
            validated["quarantine"],
            source_state.info,  # type: ignore[arg-type]
            expected_size=row["size_bytes"],
            expected_sha256=row["expected_sha256"],
        )
        if not verified:
            return _mark_journal_needs_operator(
                connection,
                row,
                conflict_state=why,
                detail=f"quarantined source failed verification: {why}",
                now_iso=now_iso,
            )
        return _mark_journal_terminal(
            connection,
            row,
            phase="purge_blocked",
            reason="purge did not execute; quarantined source is intact",
            now_iso=now_iso,
            error="purge did not execute; quarantined source is intact",
        )

    journal_file_id = int(row["file_id"]) if row["file_id"] is not None else None
    scope, detail, resolved_file_id = _purge_file_inventory_scope(
        connection,
        action,
        journal_file_id=journal_file_id,
    )
    if scope == "ambiguous":
        return _mark_journal_needs_operator(
            connection,
            row,
            conflict_state="inventory_identity_ambiguous",
            detail=detail,
            now_iso=now_iso,
        )
    with schema.durable_write(connection):
        with connection:
            connection.execute(
                "UPDATE quarantine_actions SET status = 'purged', purged_at = ? "
                "WHERE action_id = ?",
                (now_iso, int(action["action_id"])),
            )
            if scope == "mark_missing" and resolved_file_id is not None:
                connection.execute(
                    "UPDATE files SET status = 'missing' WHERE file_id = ?",
                    (resolved_file_id,),
                )
            connection.execute(
                "UPDATE quarantine_journal SET action_id = ?, phase = 'purged', "
                "conflict_state = NULL, error = NULL, updated_at = ?, "
                "completed_at = ? WHERE journal_id = ?",
                (
                    int(action["action_id"]),
                    now_iso,
                    now_iso,
                    int(row["journal_id"]),
                ),
            )
    reason = "interrupted purge finalized"
    if scope == "preserve":
        reason += "; replacement inventory preserved"
    return _journal_item_from_row(
        row,
        phase="purged",
        reason=reason,
        action_id=int(action["action_id"]),
    )

def _finalize_purge_audit(
    connection: sqlite3.Connection,
    *,
    journal_id: int,
    action_id: int,
    file_id: int | None,
    now_iso: str,
) -> None:
    action = connection.execute(
        "SELECT * FROM quarantine_actions WHERE action_id = ?", (int(action_id),)
    ).fetchone()
    journal = connection.execute(
        "SELECT * FROM quarantine_journal WHERE journal_id = ?", (int(journal_id),)
    ).fetchone()
    if action is None or journal is None:
        raise sqlite3.IntegrityError(
            "purge audit target is missing its action or journal row"
        )
    journal_file_id = (
        int(journal["file_id"]) if journal["file_id"] is not None else None
    )
    if (
        file_id is not None
        and journal_file_id is not None
        and int(file_id) != journal_file_id
    ):
        scope, detail, resolved_file_id = (
            "ambiguous",
            "purge audit file_id does not match the linked journal",
            None,
        )
    else:
        scope, detail, resolved_file_id = _purge_file_inventory_scope(
            connection,
            action,
            journal_file_id=journal_file_id,
        )
    with connection:
        if scope == "ambiguous":
            connection.execute(
                "UPDATE quarantine_actions SET status = 'purged', purged_at = ? "
                "WHERE action_id = ?",
                (now_iso, int(action_id)),
            )
            connection.execute(
                "UPDATE quarantine_journal SET action_id = ?, "
                "phase = 'needs_operator', "
                "conflict_state = 'inventory_identity_ambiguous', "
                "error = ?, updated_at = ?, completed_at = ? "
                "WHERE journal_id = ?",
                (
                    int(action_id),
                    _clean_reason(detail) or None,
                    now_iso,
                    now_iso,
                    int(journal_id),
                ),
            )
            return
        connection.execute(
            "UPDATE quarantine_actions SET status = 'purged', purged_at = ? "
            "WHERE action_id = ?",
            (now_iso, int(action_id)),
        )
        if scope == "mark_missing" and resolved_file_id is not None:
            connection.execute(
                "UPDATE files SET status = 'missing' WHERE file_id = ?",
                (resolved_file_id,),
            )
        connection.execute(
            "UPDATE quarantine_journal SET action_id = ?, phase = 'purged', "
            "conflict_state = NULL, error = NULL, updated_at = ?, "
            "completed_at = ? WHERE journal_id = ?",
            (int(action_id), now_iso, now_iso, int(journal_id)),
        )
