"""Durable quarantine journal facade: reconciliation entry point and helper exports.

The implementation is split across cohesive modules so each stays below the
project's line-count guideline while preserving the historical module surface:

* :mod:`triage_executor_journal_records` — journal records, provenance/path
  checks, hash verification, and move/rollback audit finalization.
* :mod:`triage_executor_journal_purge` — purge-specific identity scoping,
  reconciliation, and audit finalization.
* :mod:`triage_executor_journal_reconcile` — move/rollback reconciliation
  classification and journal conflict handling.
"""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterable
from datetime import datetime

import triage_guardrails as guardrails
import triage_linux_preview as linux_preview
import triage_schema as schema

from triage_executor_journal_purge import (
    _finalize_purge_audit,
    _purge_file_inventory_scope,
    _reconcile_purge_entry,
)
from triage_executor_journal_reconcile import (
    _JOURNAL_ACTIVE_PHASES,
    _reconcile_journal_entry,
    _reconcile_move_entry,
    _reconcile_quarantine_journal_locked,
    _reconcile_rollback_entry,
)
from triage_executor_journal_records import (
    _JournalPathState,
    _action_matches_journal,
    _finalize_move_audit,
    _finalize_rollback_audit,
    _has_journal_conflict,
    _journal_conflict_index,
    _journal_item_from_row,
    _journal_path_key,
    _journal_sha,
    _mark_journal_needs_operator,
    _mark_journal_terminal,
    _observe_journal_path,
    _reconcile_action_hash,
    _stored_action_hash,
    _validated_journal_paths,
    _verify_journal_file,
    _verify_stored_quarantine_source,
)
from triage_executor_models import (
    JournalReconciliationResult,
    _utc_iso_for,
)

__all__ = [
    "_JOURNAL_ACTIVE_PHASES",
    "_JournalPathState",
    "_action_matches_journal",
    "_finalize_move_audit",
    "_finalize_purge_audit",
    "_finalize_rollback_audit",
    "_has_journal_conflict",
    "_journal_conflict_index",
    "_journal_item_from_row",
    "_journal_path_key",
    "_journal_sha",
    "_mark_journal_needs_operator",
    "_mark_journal_terminal",
    "_observe_journal_path",
    "_purge_file_inventory_scope",
    "_reconcile_action_hash",
    "_reconcile_journal_entry",
    "_reconcile_move_entry",
    "_reconcile_purge_entry",
    "_reconcile_quarantine_journal_locked",
    "_reconcile_rollback_entry",
    "_stored_action_hash",
    "_validated_journal_paths",
    "_verify_journal_file",
    "_verify_stored_quarantine_source",
    "reconcile_quarantine_journal",
]


def reconcile_quarantine_journal(
    connection: sqlite3.Connection,
    *,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
    now: datetime | None = None,
) -> JournalReconciliationResult:
    """Classify and finalize interrupted move/rollback/purge journal intents.

    The entire reconciliation runs under the single-writer lock.  It only updates
    journal/audit rows based on read-only filesystem observations; it never moves,
    overwrites, or deletes user files or orphan temporary copy files.  Conflicts
    are recorded as ``needs_operator`` and block later operations on those paths.
    """

    linux_preview.require_mutation_allowed("reconcile")
    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    now_iso = _utc_iso_for(now)
    with schema.writer_lock(connection):
        return _reconcile_quarantine_journal_locked(
            connection,
            now_iso=now_iso,
            extra_deny=extra_deny,
            policy=policy,
        )
