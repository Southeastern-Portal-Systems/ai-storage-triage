"""Shared result models and constants for the quarantine executor."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import triage_guardrails as guardrails
import triage_schema as schema

MIN_CONFIDENCE_FLOOR = guardrails.QUARANTINE_MIN_CONFIDENCE_FLOOR

DEFAULT_MIN_CONFIDENCE = MIN_CONFIDENCE_FLOOR

DEFAULT_PURGE_AFTER_DAYS = 30

COPY_CHUNK_BYTES = 1024 * 1024

_PARTIAL_PREFIX = ".triage-part-"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

ITEM_STATUSES: tuple[str, ...] = (
    "planned",
    "verified",
    "moved",
    "blocked",
    "skipped",
    "failed",
    "missing",
    "restored",
    "purged",
)

# Journal phases that still mean "interrupted": reconciliation leaves an entry in
# its active phase when a preflight hold blocks it, so it is reported as unwritten.
# These keys mirror ``_JOURNAL_ACTIVE_PHASES`` in
# ``triage_executor_journal_reconcile`` (locked by a test against drift).
UNWRITTEN_PHASES: frozenset[str] = frozenset(
    {"prepared", "rollback_prepared", "purge_prepared"}
)

@dataclass(frozen=True)
class FileIdentity:
    """Handle-validated identity for a mutation source or destination."""

    path: str
    device: int
    inode: int
    size: int
    mtime: float
    mtime_ns: int
    sha256: str


class MutationVerificationError(OSError):
    """Fail-closed mutation identity error with an optional journal conflict."""

    def __init__(self, message: str, *, conflict_state: str | None = None) -> None:
        super().__init__(message)
        self.conflict_state = conflict_state


@dataclass(frozen=True)
class QuarantineItem:
    """Outcome for one candidate path."""

    file_id: int | None
    original_path: str
    quarantine_path: str
    size_bytes: int | None
    status: str
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "file_id": self.file_id,
            "original_path": self.original_path,
            "quarantine_path": self.quarantine_path,
            "size_bytes": self.size_bytes,
            "status": self.status,
            "reason": self.reason,
        }

@dataclass(frozen=True)
class JournalReconciliationItem:
    """Outcome for one interrupted journal intent."""

    journal_id: int
    operation: str
    previous_phase: str
    phase: str
    batch_id: str
    action_id: int | None
    file_id: int | None
    original_path: str
    quarantine_path: str
    temp_path: str | None
    size_bytes: int | None
    reason: str = ""
    conflict_state: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "journal_id": self.journal_id,
            "operation": self.operation,
            "previous_phase": self.previous_phase,
            "phase": self.phase,
            "batch_id": self.batch_id,
            "action_id": self.action_id,
            "file_id": self.file_id,
            "original_path": self.original_path,
            "quarantine_path": self.quarantine_path,
            "temp_path": self.temp_path,
            "size_bytes": self.size_bytes,
            "reason": self.reason,
            "conflict_state": self.conflict_state,
        }

@dataclass(frozen=True)
class JournalReconciliationResult:
    """Aggregate result of reconciling interrupted quarantine journal rows."""

    items: tuple[JournalReconciliationItem, ...] = ()

    def _count(self, phase: str) -> int:
        return sum(1 for item in self.items if item.phase == phase)

    @property
    def needs_operator(self) -> int:
        return self._count("needs_operator")

    @property
    def unwritten_items(self) -> tuple[JournalReconciliationItem, ...]:
        """Entries reconciliation left in an active phase (held, not written)."""
        return tuple(item for item in self.items if item.phase in UNWRITTEN_PHASES)

    @property
    def unwritten(self) -> int:
        return len(self.unwritten_items)

    def as_dict(self) -> dict[str, Any]:
        counts = {
            "processed": len(self.items),
            "needs_operator": self.needs_operator,
            "unwritten": self.unwritten,
            "aborted": self._count("aborted"),
            "moved": self._count("moved"),
            "rollback_blocked": self._count("rollback_blocked"),
            "restored": self._count("restored"),
            "purge_blocked": self._count("purge_blocked"),
            "purged": self._count("purged"),
        }
        return {
            "counts": counts,
            "items": [item.as_dict() for item in self.items],
        }

@dataclass(frozen=True)
class QuarantineResult:
    """Aggregate result of an execute/rollback/purge call."""

    batch_id: str | None
    dry_run: bool
    items: tuple[QuarantineItem, ...] = ()
    approval_required: bool = False

    def _count(self, status: str) -> int:
        return sum(1 for item in self.items if item.status == status)

    @property
    def moved(self) -> int:
        return self._count("moved")

    @property
    def planned(self) -> int:
        return self._count("planned")

    @property
    def verified(self) -> int:
        return self._count("verified")

    @property
    def blocked(self) -> int:
        return self._count("blocked")

    @property
    def skipped(self) -> int:
        return self._count("skipped") + self._count("missing")

    @property
    def failed(self) -> int:
        return self._count("failed")

    @property
    def restored(self) -> int:
        return self._count("restored")

    @property
    def purged(self) -> int:
        return self._count("purged")

    @property
    def total_bytes(self) -> int:
        return sum(item.size_bytes for item in self.items if item.size_bytes is not None)

    def as_dict(self) -> dict[str, Any]:
        return {
            "batch_id": self.batch_id,
            "dry_run": self.dry_run,
            "approval_required": self.approval_required,
            "counts": {
                "planned": self.planned,
                "verified": self.verified,
                "moved": self.moved,
                "blocked": self.blocked,
                "skipped": self.skipped,
                "failed": self.failed,
                "restored": self.restored,
                "purged": self.purged,
            },
            "total_bytes": self.total_bytes,
            "items": [item.as_dict() for item in self.items],
        }

def _clean_reason(value: Any) -> str:
    text = guardrails.redact_text(str(value or ""))
    return " ".join(text.replace("\r", " ").replace("\n", " ").split())[:500]

def _utc_iso_for(now: datetime | None = None) -> str:
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return schema.to_utc_iso(current.timestamp()) or schema.utc_now_iso()


def _require_bool(value: Any, name: str) -> bool:
    """Validate a safety gate flag strictly; reject truthy strings/numbers."""

    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


def executor_facade() -> Any:
    """Return the public ``triage_executor`` facade at call time.

    Low-level OS primitives stay patchable on the facade, so extracted
    modules resolve those calls dynamically rather than binding them once.
    """

    import triage_executor

    return triage_executor
