"""Read-only grouped cleanup previews (Phase 7C.2).

The preview answers one operator question: *what stays, what moves, what is
stale, what was already applied, and what is blocked?*  It is strictly
read-only: it never acquires the writer lock, never inserts/updates rows, and
never creates quarantine directories or journals.  Candidate eligibility and
freshness checks reuse the executor facade in ``dry_run=True`` mode so the
preview and the real apply path share the same guardrails.

A deterministic ``preview_id`` fingerprints the previewed inventory, decision
bindings, and dry-run outcomes.  ``execute --apply --preview-id`` can bind an
apply run to that snapshot; if anything previewed changed, the executor
refuses before any filesystem or journal mutation and asks for a re-preview.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

import triage_executor as executor
import triage_guardrails as guardrails
import triage_schema as schema
from triage_executor_models import DEFAULT_MIN_CONFIDENCE, QuarantineResult
from triage_executor_numeric import size_or_none as _size_or_none

PREVIEW_BATCH_ID = "preview-dry-run"
BUCKET_ORDER: tuple[str, ...] = (
    "move",
    "stay",
    "stale",
    "already_applied",
    "blocked",
)
GROUP_DIMENSIONS: tuple[str, ...] = (
    "folder",
    "category",
    "decision_source",
    "duplicate_group",
)

_STALE_MARKERS: tuple[str, ...] = (
    "source changed since analysis",
    "content identity",
    "content generation",
    "re-review required",
    "source file is missing",
    "source file became unavailable",
    "source drive is offline or unavailable",
    "full hash unreadable",
    "decision changed after selection",
    "no longer exists",
    "no longer active",
)

_PREVIEW_SELECT = (
    "SELECT d.decision_id, d.file_id, d.group_id, d.verdict, d.confidence, "
    "       d.category, d.reason, d.decision_source, d.target_type, "
    "       d.status AS decision_status, d.created_at, d.updated_at, "
    "       d.source_content_generation, d.source_content_identity, "
    "       f.drive_serial, f.drive_label, f.rel_path, f.abs_path, f.parent_dir, "
    "       f.filename, f.size_bytes, f.mtime_utc, f.ctime_utc, f.inode_id, "
    "       f.nlink, f.full_hash, f.content_generation, f.status AS file_status, "
    "       q.batch_id AS quarantine_batch_id, q.moved_at AS quarantined_at "
    "FROM triage_decisions d "
    "JOIN files f ON f.file_id = d.file_id "
    "LEFT JOIN quarantine_actions q "
    "       ON q.file_id = f.file_id AND q.status = 'quarantined' "
    "ORDER BY d.decision_id ASC"
)


class StalePreviewError(ValueError):
    """Raised when an apply run is bound to a preview that is no longer current."""


def _drive_of(path: str) -> str:
    drive = Path(path).drive
    if drive:
        return drive.rstrip(":").upper()
    parts = Path(path).parts
    return str(parts[0]).upper() if parts else ""


def _empty_totals() -> dict[str, dict[str, int]]:
    return {
        bucket: {"count": 0, "bytes": 0, "unknown_sizes": 0}
        for bucket in BUCKET_ORDER
    }


def _add_to_totals(
    totals: dict[str, dict[str, int]], bucket: str, size_bytes: int | None
) -> None:
    totals[bucket]["count"] += 1
    if size_bytes is None:
        # An unreadable byte count is counted, never folded into zero bytes.
        totals[bucket]["unknown_sizes"] += 1
        return
    totals[bucket]["bytes"] += size_bytes


def _is_stale_reason(reason: str) -> bool:
    lowered = reason.casefold()
    return any(marker in lowered for marker in _STALE_MARKERS)


def _folder_key(row: sqlite3.Row) -> str:
    return str(row["parent_dir"] or "(unknown folder)")


def _category_key(row: sqlite3.Row) -> str:
    return str(row["category"] or "uncategorized")


def _group_key(row: sqlite3.Row) -> str:
    group_id = row["group_id"]
    return "ungrouped" if group_id is None else f"group:{int(group_id)}"


def _group_label(dimension: str, key: str, row: sqlite3.Row) -> str:
    if dimension == "duplicate_group":
        if row["group_id"] is None:
            return "No duplicate group"
        return f"Duplicate group #{int(row['group_id'])}"
    return key


def _dimension_key(dimension: str, row: sqlite3.Row) -> str:
    if dimension == "folder":
        return _folder_key(row)
    if dimension == "category":
        return _category_key(row)
    if dimension == "decision_source":
        return str(row["decision_source"] or "unknown")
    if dimension == "duplicate_group":
        return _group_key(row)
    raise ValueError(f"unknown preview group dimension: {dimension}")


def _classify(
    row: sqlite3.Row,
    dry_item: Any,
    *,
    min_confidence: float,
    limit: int | None,
) -> tuple[str, str]:
    """Return ``(bucket, reason)`` for one decision row."""

    decision_status = str(row["decision_status"] or "")
    file_status = str(row["file_status"] or "")
    quarantine_batch = row["quarantine_batch_id"]
    if (
        decision_status == "applied"
        or file_status == "quarantined"
        or quarantine_batch is not None
    ):
        if quarantine_batch is not None:
            reason = f"file is already in quarantine batch {quarantine_batch}"
        else:
            reason = "decision was already applied"
        return "already_applied", guardrails.redact_text(reason)

    if decision_status == "blocked_by_guardrail":
        return "blocked", "decision status is blocked_by_guardrail; file stays"
    if decision_status == "dismissed":
        return "stay", "decision was dismissed; file stays"

    if dry_item is not None:
        status = str(dry_item.status)
        reason = guardrails.redact_text(str(dry_item.reason or ""))
        if status == "planned":
            return "move", reason or "dry run; no files were moved"
        if _is_stale_reason(reason):
            return "stale", reason or "item changed since analysis; re-preview required"
        return "blocked", reason or f"candidate is {status}; file stays"

    verdict = str(row["verdict"] or "")
    confidence = float(row["confidence"] or 0.0)
    if verdict == "quarantine" and decision_status == "pending" and file_status == "active":
        if confidence < float(min_confidence):
            return (
                "stay",
                f"below confidence gate ({confidence:.2f} < {min_confidence:.2f}); file stays",
            )
        if limit is not None:
            return "stay", "eligible but outside the preview limit; file stays"
        return "stay", "not selected for quarantine; file stays"
    if verdict == "keep":
        return "stay", "keep verdict; file stays"
    if verdict == "review":
        return "stay", "awaiting operator review; file stays"
    if verdict == "unassigned":
        return "stay", "unassigned decision; file stays"
    return "stay", f"verdict {verdict or 'unknown'} stays; file stays"


def _display_reason(row: sqlite3.Row, bucket: str, reason: str) -> str:
    text = guardrails.redact_text(str(reason or ""))
    if text:
        return text
    return guardrails.redact_text(str(row["reason"] or "no reason recorded"))


def _fingerprint_size(value: Any) -> Any:
    """The ``size_bytes`` slot of a fingerprinted row.

    A byte count the numeric contract accepts is included as that integer, so
    valid rows keep the exact payload they always had.  A value the contract
    refuses is tagged with its stored kind and exact stored value instead of
    collapsing to ``None``: ``"not-a-size"`` and ``4.5`` both display as
    ``NULL`` but must not share a ``preview_id``, or a rewrite from one
    malformed value to another would leave a stale preview looking fresh.
    """

    size_bytes = _size_or_none(value)
    if size_bytes is not None:
        return size_bytes
    if value is None:
        return {"unknown": "null"}
    if isinstance(value, bool):
        return {"unknown": "bool", "value": bool(value)}
    if isinstance(value, int):
        return {"unknown": "int", "value": str(value)}
    if isinstance(value, float):
        return {"unknown": "real", "value": repr(float(value))}
    if isinstance(value, bytes):
        return {"unknown": "blob", "value": value.hex()}
    return {"unknown": type(value).__name__, "value": str(value)}


def _fingerprint_row(row: sqlite3.Row, dry_item: Any) -> dict[str, Any]:
    return {
        "decision_id": int(row["decision_id"]),
        "file_id": int(row["file_id"]),
        "group_id": int(row["group_id"]) if row["group_id"] is not None else None,
        "verdict": row["verdict"],
        "confidence": float(row["confidence"] or 0.0),
        "category": row["category"],
        "reason": row["reason"],
        "decision_source": row["decision_source"],
        "target_type": row["target_type"],
        "decision_status": row["decision_status"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "source_content_generation": row["source_content_generation"],
        "source_content_identity": row["source_content_identity"],
        "drive_serial": row["drive_serial"],
        "drive_label": row["drive_label"],
        "rel_path": row["rel_path"],
        "abs_path": row["abs_path"],
        "parent_dir": row["parent_dir"],
        "filename": row["filename"],
        "size_bytes": _fingerprint_size(row["size_bytes"]),
        "mtime_utc": row["mtime_utc"],
        "ctime_utc": row["ctime_utc"],
        "inode_id": row["inode_id"],
        "nlink": row["nlink"],
        "full_hash": row["full_hash"],
        "content_generation": row["content_generation"],
        "file_status": row["file_status"],
        "quarantine_batch_id": row["quarantine_batch_id"],
        "quarantined_at": row["quarantined_at"],
        "dry_status": str(dry_item.status) if dry_item is not None else None,
        "dry_reason": str(dry_item.reason or "") if dry_item is not None else None,
    }


def _compute_fingerprint(
    rows: Iterable[sqlite3.Row],
    dry_by_file: Mapping[int, Any],
    *,
    min_confidence: float,
    limit: int | None,
    drive_root: str | Path | None,
    quarantine_root: str | Path | None,
) -> str:
    payload = {
        "min_confidence": float(min_confidence),
        "limit": int(limit) if limit is not None else None,
        "drive_root": str(drive_root) if drive_root is not None else None,
        "quarantine_root": (
            str(quarantine_root) if quarantine_root is not None else None
        ),
        "rows": [
            _fingerprint_row(row, dry_by_file.get(int(row["file_id"])))
            for row in rows
        ],
    }
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_cleanup_preview(
    connection: sqlite3.Connection,
    *,
    min_confidence: float = DEFAULT_MIN_CONFIDENCE,
    drive_root: str | Path | None = None,
    quarantine_root: str | Path | None = None,
    extra_deny: Iterable[str | Path] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
    limit: int | None = None,
    now: datetime | None = None,
    group_by: str = "all",
    dry_result: QuarantineResult | None = None,
) -> dict[str, Any]:
    """Return a read-only grouped cleanup preview.

    The function never writes to SQLite, the quarantine folder, or the journal.
    ``dry_result`` lets a caller reuse an already-computed executor dry-run
    result without running the read-only checks twice.  ``preview_id`` covers
    the inventory/decision rows and dry-run outcomes, not the requested group
    view or the preview's display timestamp.
    """

    threshold = guardrails.validate_quarantine_min_confidence(
        min_confidence, label="min_confidence"
    )
    if limit is not None and int(limit) < 0:
        raise ValueError("limit must be non-negative")
    if group_by != "all" and group_by not in GROUP_DIMENSIONS:
        raise ValueError(f"unknown preview group dimension: {group_by}")
    executor.validate_quarantine_root(drive_root, quarantine_root)

    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row

    result = dry_result
    if result is None:
        result = executor.execute_quarantine(
            connection,
            min_confidence=threshold,
            dry_run=True,
            batch_id=PREVIEW_BATCH_ID,
            drive_root=drive_root,
            quarantine_root=quarantine_root,
            extra_deny=extra_deny,
            policy=policy,
            limit=limit,
            now=now,
        )
    dry_by_file = {
        int(item.file_id): item
        for item in result.items
        if item.file_id is not None
    }
    rows = connection.execute(_PREVIEW_SELECT).fetchall()

    buckets = _empty_totals()
    grouped: dict[str, dict[str, dict[str, Any]]] = {
        dimension: {} for dimension in GROUP_DIMENSIONS
    }
    items: list[dict[str, Any]] = []
    for row in rows:
        file_id = int(row["file_id"])
        dry_item = dry_by_file.get(file_id)
        bucket, reason = _classify(
            row, dry_item, min_confidence=threshold, limit=limit
        )
        size_bytes = _size_or_none(row["size_bytes"])
        reason = _display_reason(row, bucket, reason)
        abs_path = str(row["abs_path"] or "")
        item = {
            "decision_id": int(row["decision_id"]),
            "file_id": file_id,
            "group_id": (
                int(row["group_id"]) if row["group_id"] is not None else None
            ),
            "folder": _folder_key(row),
            "category": _category_key(row),
            "decision_source": str(row["decision_source"] or "unknown"),
            "verdict": str(row["verdict"] or ""),
            "confidence": float(row["confidence"] or 0.0),
            "decision_status": str(row["decision_status"] or ""),
            "file_status": str(row["file_status"] or ""),
            "target_type": row["target_type"],
            "abs_path": abs_path,
            "filename": str(row["filename"] or ""),
            "drive": _drive_of(abs_path),
            "size_bytes": size_bytes,
            "bucket": bucket,
            "reason": reason,
            "quarantine_path": (
                str(dry_item.quarantine_path or "")
                if dry_item is not None
                else ""
            ),
            "quarantine_batch_id": row["quarantine_batch_id"],
        }
        items.append(item)
        _add_to_totals(buckets, bucket, size_bytes)

        for dimension in GROUP_DIMENSIONS:
            key = _dimension_key(dimension, row)
            entry = grouped[dimension].get(key)
            if entry is None:
                entry = {
                    "dimension": dimension,
                    "key": key,
                    "label": _group_label(dimension, key, row),
                    "counts": {name: 0 for name in BUCKET_ORDER},
                    "bytes": {name: 0 for name in BUCKET_ORDER},
                    "unknown_sizes": {name: 0 for name in BUCKET_ORDER},
                    "items": [],
                }
                grouped[dimension][key] = entry
            entry["counts"][bucket] += 1
            if size_bytes is None:
                entry["unknown_sizes"][bucket] += 1
            else:
                entry["bytes"][bucket] += size_bytes
            entry["items"].append(item)

    dimensions = (
        GROUP_DIMENSIONS if group_by == "all" else (group_by,)
    )
    groups: dict[str, list[dict[str, Any]]] = {}
    for dimension in dimensions:
        groups[dimension] = sorted(
            grouped[dimension].values(),
            key=lambda entry: (str(entry["key"]).casefold(), str(entry["dimension"])),
        )

    preview_id = _compute_fingerprint(
        rows,
        dry_by_file,
        min_confidence=threshold,
        limit=limit,
        drive_root=drive_root,
        quarantine_root=quarantine_root,
    )
    result_payload = result.as_dict()
    return {
        "preview_id": preview_id,
        "dry_run": True,
        "batch_id": result.batch_id,
        "min_confidence": threshold,
        "limit": limit,
        "generated_at": schema.utc_now_iso(),
        "buckets": buckets,
        "total": {
            "decisions": len(items),
            "bytes": sum(
                item["size_bytes"]
                for item in items
                if item["size_bytes"] is not None
            ),
            "unknown_sizes": sum(
                1 for item in items if item["size_bytes"] is None
            ),
        },
        "groups": groups,
        "items": items,
        "result": result_payload,
    }


def preview_fingerprint(
    connection: sqlite3.Connection,
    *,
    min_confidence: float = DEFAULT_MIN_CONFIDENCE,
    drive_root: str | Path | None = None,
    quarantine_root: str | Path | None = None,
    extra_deny: Iterable[str | Path] | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
    limit: int | None = None,
    now: datetime | None = None,
) -> str:
    """Return only the deterministic preview fingerprint (read-only)."""

    return str(
        build_cleanup_preview(
            connection,
            min_confidence=min_confidence,
            drive_root=drive_root,
            quarantine_root=quarantine_root,
            extra_deny=extra_deny,
            policy=policy,
            limit=limit,
            now=now,
        )["preview_id"]
    )
