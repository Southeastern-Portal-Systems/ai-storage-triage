"""Deterministic hard-rule pre-filter and canonical-path resolver (Phase 2).

Only high-certainty clutter is decided here, before any LLM token is spent:

* **Known ephemeral caches** (``__pycache__``, ``.pytest_cache``, ``.mypy_cache``,
  ``Thumbs.db``, ``.DS_Store``) are marked ``quarantine`` with confidence ``0.99``.
* **Canonical archive rule** — exact duplicates are ranked by configured
  ``drive_priority`` and filename descriptiveness.  The best copy is ``keep`` and
  lower-ranked clones are ``quarantine`` with confidence ``1.0``.
* **Ambiguous duplicates** (equal drive priority *and* equal filename score) and
  **standalone stale files** stay ``unassigned`` for Phase 3-4 semantic triage.

Hardlinked paths share ``inode_id`` and therefore one physical file; a group that
contains a hardlinked alias is left fully ``unassigned`` so a rule can never
"reclaim" bytes that are not actually duplicated.  Every candidate is re-checked
against :func:`triage_guardrails.is_protected_path` even though the scanner already
pruned protected paths.

Existing ``llm``/``operator`` decisions are never overwritten.  Configuration is
loaded through :func:`triage_guardrails.load_config`; no ``.env`` or process
environment is read.
"""

from __future__ import annotations

import logging
import os
import re
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import triage_guardrails as guardrails
import triage_identity as content_identity
from triage_schema import parse_utc_iso, to_utc_iso

logger = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = REPO_ROOT / "config" / "triage.config.json"

EPHEMERAL_DIRECTORIES: frozenset[str] = frozenset(
    {"__pycache__", ".pytest_cache", ".mypy_cache"}
)
EPHEMERAL_FILENAMES: frozenset[str] = frozenset({"thumbs.db", ".ds_store"})

# Files outside every configured pattern rank behind matched patterns but tie with
# each other, which is exactly what the ambiguity rule needs.
UNRANKED_DRIVE = 1000

_PRIORITY_DUPLICATE = 30
_PRIORITY_AMBIGUOUS = 20
_PRIORITY_STALE = 10
_PRIORITY_GUARDRAIL = 100

_CATEGORY_EPHEMERAL = "regenerable_build_artifact"
_CATEGORY_REDUNDANT = "redundant_backup"
_CATEGORY_AMBIGUOUS = "ambiguous_data"


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class DrivePriority:
    """A configured path prefix and its preference rank (lower is better)."""

    pattern: str
    rank: int


@dataclass(frozen=True)
class RuleSettings:
    """Rule-relevant subset of ``triage.config.json``."""

    drive_priority: tuple[DrivePriority, ...] = ()
    stale_days: int = 365


def _parse_drive_priority(value: Any) -> tuple[DrivePriority, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ValueError("drive_priority must be a JSON array")
    parsed: list[DrivePriority] = []
    for index, entry in enumerate(value):
        if not isinstance(entry, Mapping):
            raise ValueError(f"drive_priority[{index}] must be an object")
        pattern = entry.get("pattern")
        rank = entry.get("rank")
        if not isinstance(pattern, str) or not pattern.strip():
            raise ValueError(f"drive_priority[{index}].pattern must be a non-empty string")
        try:
            parsed.append(DrivePriority(pattern=pattern.strip(), rank=int(rank)))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"drive_priority[{index}].rank must be an integer") from exc
    return tuple(parsed)


def settings_from_config(config: Mapping[str, Any]) -> RuleSettings:
    """Build :class:`RuleSettings` from an already validated config mapping."""

    scan = config.get("scan", {})
    if not isinstance(scan, Mapping):
        raise ValueError("scan section must be a JSON object")
    stale_raw = scan.get("stale_days", 365)
    try:
        stale_days = int(stale_raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("scan.stale_days must be a non-negative integer") from exc
    if stale_days < 0:
        raise ValueError("scan.stale_days must be a non-negative integer")
    return RuleSettings(
        drive_priority=_parse_drive_priority(config.get("drive_priority")),
        stale_days=stale_days,
    )


def load_rule_settings(
    config_path: str | os.PathLike[str] | None = None,
) -> RuleSettings:
    """Load rule settings through the guardrail config validator."""

    config = guardrails.load_config(config_path or DEFAULT_CONFIG_PATH)
    return settings_from_config(config)


# --------------------------------------------------------------------------- #
# Ranking helpers
# --------------------------------------------------------------------------- #


def drive_rank(path: str | os.PathLike[str], priorities: Iterable[DrivePriority]) -> int:
    """Return the best (lowest) configured rank whose prefix contains ``path``."""

    normalized = guardrails.normalize_path(path)
    ranks: list[int] = []
    for priority in priorities:
        if not priority.pattern:
            continue
        prefix = guardrails.normalize_path(priority.pattern).rstrip("\\/")
        if normalized == prefix or normalized.startswith(prefix + os.sep):
            ranks.append(int(priority.rank))
    return min(ranks) if ranks else UNRANKED_DRIVE


def filename_penalty(filename: str) -> int:
    """Score how likely a filename is a low-value copy (lower is better).

    Penalizes ``Copy of ...`` prefixes, trailing ``copy`` markers, duplicate
    suffixes such as ``(1)``, and camera-style ``IMG_`` names.  Unknown names score
    ``0`` so the resolver never invents a preference.
    """

    stem = os.path.splitext(filename)[0].casefold()
    penalty = 0
    if stem.startswith("copy of "):
        penalty += 30
    if stem.endswith((" copy", "-copy", "_copy")):
        penalty += 25
    if re.search(r"\(\d+\)", stem):
        penalty += 10
    if stem.startswith("img_"):
        penalty += 5
    return penalty


def is_ephemeral(path: str | os.PathLike[str], filename: str | None = None) -> bool:
    """Return True for known regenerable cache/build artifacts."""

    name = filename if filename is not None else os.path.basename(os.fspath(path))
    if name.casefold() in EPHEMERAL_FILENAMES:
        return True
    parts = [part.casefold() for part in re.split(r"[\\/]+", os.fspath(path)) if part]
    return any(part in EPHEMERAL_DIRECTORIES for part in parts[:-1])


def _physical_key(row: sqlite3.Row) -> str:
    return str(row["inode_id"] or f"path:{os.path.normcase(row['abs_path'])}")


# --------------------------------------------------------------------------- #
# Decision collection
# --------------------------------------------------------------------------- #


@dataclass
class _Decision:
    verdict: str
    confidence: float
    reason: str
    priority: int
    category: str | None = None
    group_id: int | None = None


@dataclass
class RuleStats:
    """Counters returned by :func:`apply_rules`."""

    ephemeral_quarantined: int = 0
    duplicate_groups: int = 0
    canonical_groups: int = 0
    duplicate_kept: int = 0
    duplicate_quarantined: int = 0
    ambiguous_groups: int = 0
    ambiguous_files: int = 0
    hardlink_groups: int = 0
    stale_unassigned: int = 0
    guardrail_blocked: int = 0
    skipped_existing: int = 0
    skipped_malformed: int = 0
    decisions_written: int = 0
    decisions_cleared: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "ephemeral_quarantined": self.ephemeral_quarantined,
            "duplicate_groups": self.duplicate_groups,
            "canonical_groups": self.canonical_groups,
            "duplicate_kept": self.duplicate_kept,
            "duplicate_quarantined": self.duplicate_quarantined,
            "ambiguous_groups": self.ambiguous_groups,
            "ambiguous_files": self.ambiguous_files,
            "hardlink_groups": self.hardlink_groups,
            "stale_unassigned": self.stale_unassigned,
            "guardrail_blocked": self.guardrail_blocked,
            "skipped_existing": self.skipped_existing,
            "skipped_malformed": self.skipped_malformed,
            "decisions_written": self.decisions_written,
            "decisions_cleared": self.decisions_cleared,
        }


def _choose(existing: _Decision | None, candidate: _Decision) -> _Decision:
    """Keep the higher-priority decision; ties keep the earlier (stable) rule."""

    if existing is None or candidate.priority > existing.priority:
        return candidate
    return existing


# --------------------------------------------------------------------------- #
# Rule engine
# --------------------------------------------------------------------------- #


def apply_rules(
    connection: sqlite3.Connection,
    *,
    settings: RuleSettings | None = None,
    now: datetime | None = None,
) -> RuleStats:
    """Apply deterministic rules and persist ``triage_decisions`` rows."""

    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    settings = settings or RuleSettings()
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    current = current.astimezone(timezone.utc)

    stats = RuleStats()
    rows = connection.execute(
        "SELECT file_id, drive_serial, rel_path, abs_path, filename, size_bytes, "
        "mtime_utc, ctime_utc, inode_id, nlink, full_hash, content_generation "
        "FROM files WHERE status = 'active' ORDER BY file_id"
    ).fetchall()
    rows_by_id = {int(row["file_id"]): row for row in rows}
    group_ids = {
        str(row["full_hash"]): int(row["group_id"])
        for row in connection.execute(
            "SELECT group_id, full_hash FROM duplicate_groups"
        ).fetchall()
    }

    decisions: dict[int, _Decision] = {}

    def assign(row: sqlite3.Row, candidate: _Decision) -> None:
        file_id = int(row["file_id"])
        decisions[file_id] = _choose(decisions.get(file_id), candidate)

    # -- guardrail re-check (defense in depth) ---------------------------- #
    for row in rows:
        blocked, _reason = guardrails.is_protected_path(row["abs_path"])
        if blocked:
            stats.guardrail_blocked += 1
            assign(
                row,
                _Decision(
                    verdict="unassigned",
                    confidence=0.0,
                    reason="protected location; deterministic rules skipped it",
                    priority=_PRIORITY_GUARDRAIL,
                ),
            )

    # -- known ephemeral caches ------------------------------------------- #
    for row in rows:
        if is_ephemeral(row["abs_path"], row["filename"]):
            assign(
                row,
                _Decision(
                    verdict="quarantine",
                    confidence=0.99,
                    reason="known ephemeral cache or build artifact",
                    priority=_PRIORITY_DUPLICATE,
                    category=_CATEGORY_EPHEMERAL,
                ),
            )

    # -- canonical archive rule ------------------------------------------- #
    by_hash: dict[str, list[sqlite3.Row]] = {}
    for row in rows:
        if row["full_hash"]:
            by_hash.setdefault(str(row["full_hash"]), []).append(row)

    for full_hash, group_rows in sorted(by_hash.items()):
        # Rows already decided by a guardrail or ephemeral rule cannot become the
        # canonical copy of a duplicate group.
        group_rows = [
            row
            for row in group_rows
            if decisions.get(int(row["file_id"])) is None
            or decisions[int(row["file_id"])].priority < _PRIORITY_DUPLICATE
        ]
        if len(group_rows) < 2:
            continue
        copies: dict[str, list[sqlite3.Row]] = {}
        for row in group_rows:
            copies.setdefault(_physical_key(row), []).append(row)
        if len(copies) < 2:
            # Every path is a hardlink to the same physical file: not a duplicate.
            continue

        stats.duplicate_groups += 1
        group_id = group_ids.get(full_hash)

        if any(len(paths) > 1 for paths in copies.values()):
            stats.hardlink_groups += 1
            for row in group_rows:
                assign(
                    row,
                    _Decision(
                        verdict="unassigned",
                        confidence=0.0,
                        reason="hardlinked copy; no reclaimable space without deleting a link",
                        priority=_PRIORITY_AMBIGUOUS,
                        category=_CATEGORY_AMBIGUOUS,
                        group_id=group_id,
                    ),
                )
            continue

        ranked = sorted(
            group_rows,
            key=lambda row: (
                drive_rank(row["abs_path"], settings.drive_priority),
                filename_penalty(row["filename"]),
                os.path.normcase(row["abs_path"]),
            ),
        )
        best = ranked[0]
        second = ranked[1]
        best_key = (
            drive_rank(best["abs_path"], settings.drive_priority),
            filename_penalty(best["filename"]),
        )
        second_key = (
            drive_rank(second["abs_path"], settings.drive_priority),
            filename_penalty(second["filename"]),
        )

        if best_key == second_key:
            stats.ambiguous_groups += 1
            for row in group_rows:
                assign(
                    row,
                    _Decision(
                        verdict="unassigned",
                        confidence=0.0,
                        reason="ambiguous duplicate: equal drive priority and filename score",
                        priority=_PRIORITY_AMBIGUOUS,
                        category=_CATEGORY_AMBIGUOUS,
                        group_id=group_id,
                    ),
                )
            continue

        stats.canonical_groups += 1
        assign(
            best,
            _Decision(
                verdict="keep",
                confidence=1.0,
                reason=f"canonical copy at drive priority rank {best_key[0]}",
                priority=_PRIORITY_DUPLICATE,
                group_id=group_id,
            ),
        )
        for row in ranked[1:]:
            assign(
                row,
                _Decision(
                    verdict="quarantine",
                    confidence=1.0,
                    reason="exact duplicate of a higher-ranked canonical copy",
                    priority=_PRIORITY_DUPLICATE,
                    category=_CATEGORY_REDUNDANT,
                    group_id=group_id,
                ),
            )

    # -- standalone stale items defer to semantic triage ------------------ #
    threshold = current - timedelta(days=settings.stale_days)
    for row in rows:
        parsed = parse_utc_iso(row["mtime_utc"])
        if parsed is not None and parsed < threshold:
            assign(
                row,
                _Decision(
                    verdict="unassigned",
                    confidence=0.0,
                    reason=(
                        f"standalone item older than {settings.stale_days} days; "
                        "deferred to semantic triage"
                    ),
                    priority=_PRIORITY_STALE,
                    category=_CATEGORY_AMBIGUOUS,
                ),
            )

    # Derived counters describe the final decision set (later rules may defer to
    # an earlier, higher-priority one).
    stats.ephemeral_quarantined = sum(
        1
        for decision in decisions.values()
        if decision.verdict == "quarantine" and decision.category == _CATEGORY_EPHEMERAL
    )
    stats.duplicate_kept = sum(
        1 for decision in decisions.values() if decision.verdict == "keep"
    )
    stats.duplicate_quarantined = sum(
        1
        for decision in decisions.values()
        if decision.verdict == "quarantine" and decision.category == _CATEGORY_REDUNDANT
    )
    stats.ambiguous_files = sum(
        1
        for decision in decisions.values()
        if decision.verdict == "unassigned"
        and decision.reason.startswith("ambiguous duplicate")
    )
    stats.stale_unassigned = sum(
        1
        for decision in decisions.values()
        if decision.verdict == "unassigned"
        and decision.reason.startswith("standalone item")
    )

    # -- persist without clobbering LLM or operator verdicts -------------- #
    existing_sources = {
        int(row["file_id"]): str(row["decision_source"])
        for row in connection.execute(
            "SELECT file_id, decision_source FROM triage_decisions"
        ).fetchall()
    }
    now_iso = to_utc_iso(current.timestamp()) or ""
    written = 0
    with connection:
        for file_id in sorted(decisions):
            decision = decisions[file_id]
            if existing_sources.get(file_id) in {"llm", "operator"}:
                stats.skipped_existing += 1
                continue
            binding = content_identity.try_decision_binding(rows_by_id[file_id])
            if binding is None:
                stats.skipped_malformed += 1
                continue
            source_generation, source_identity = binding
            connection.execute(
                "INSERT INTO triage_decisions ("
                "file_id, group_id, verdict, confidence, category, reason, "
                "decision_source, status, created_at, updated_at, target_type, "
                "source_content_generation, source_content_identity"
                ") VALUES (?, ?, ?, ?, ?, ?, 'rule', 'pending', ?, ?, 'file', ?, ?) "
                "ON CONFLICT(file_id) DO UPDATE SET "
                "group_id = excluded.group_id, "
                "verdict = excluded.verdict, "
                "confidence = excluded.confidence, "
                "category = excluded.category, "
                "reason = excluded.reason, "
                "decision_source = 'rule', "
                "status = 'pending', "
                "updated_at = excluded.updated_at, "
                "target_type = 'file', "
                "source_content_generation = excluded.source_content_generation, "
                "source_content_identity = excluded.source_content_identity",
                (
                    file_id,
                    decision.group_id,
                    decision.verdict,
                    decision.confidence,
                    decision.category,
                    decision.reason,
                    now_iso,
                    now_iso,
                    source_generation,
                    source_identity,
                ),
            )
            written += 1

        stale_rule_ids = [
            file_id
            for file_id, source in existing_sources.items()
            if source == "rule" and file_id not in decisions
        ]
        for start in range(0, len(stale_rule_ids), 400):
            chunk = stale_rule_ids[start : start + 400]
            placeholders = ", ".join("?" for _ in chunk)
            cursor = connection.execute(
                "DELETE FROM triage_decisions WHERE decision_source = 'rule' "
                f"AND status = 'pending' AND file_id IN ({placeholders})",
                tuple(chunk),
            )
            stats.decisions_cleared += max(0, cursor.rowcount)
    stats.decisions_written = written

    logger.info(
        "rules complete: ephemeral=%d duplicates=%d kept=%d quarantined=%d "
        "ambiguous_groups=%d stale=%d written=%d",
        stats.ephemeral_quarantined,
        stats.duplicate_groups,
        stats.duplicate_kept,
        stats.duplicate_quarantined,
        stats.ambiguous_groups,
        stats.stale_unassigned,
        stats.decisions_written,
    )
    return stats
