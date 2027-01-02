"""Local-only review console for the AI storage triage engine.

The console is a deliberately small ``http.server`` application so it can run on
any machine with Python installed and no extra dependencies.  It binds **only** to
``127.0.0.1``; passing any other host to :func:`create_server` is an error.  Every
request also validates the ``Host`` header (DNS-rebinding defence) and, for writes,
the ``Origin`` header plus a JSON content type (cross-site request defence).

Endpoints
---------

* ``GET  /api/summary`` — totals, reclaimable/quarantined bytes, verdict/category
  counts, and the latest scan run.
* ``GET  /api/queue`` — paginated, filtered ``triage_decisions`` joined with file
  metadata, plus duplicate-group copies for side-by-side comparison.
* ``GET  /api/preview`` — read-only grouped cleanup preview (zero writes).
* ``GET  /api/find`` — read-only metadata lookup backed by ``triage_lookup``
  (zero writes, bounded page size, invalid parameters return HTTP 400).
* ``POST /api/decisions/<id>/override`` — operator verdict override.  A request to
  quarantine a protected path is refused by the same guardrails the executor uses.
* ``POST /api/decisions/bulk-override`` — all-or-nothing pending-decision override;
  every selection is bound to the reviewed content generation/identity and
  decision timestamp, validates every ID, and guardrail-rechecks every quarantine
  target before writing.  It never moves files.
* ``GET  /api/quarantine/batches`` — live quarantine batch summary.
* ``GET  /api/quarantine/batches/<id>`` — every action in one batch.
* ``POST /api/quarantine/batches/<id>/rollback`` — preview (default) or restore a
  whole batch.  A real restore requires ``{"dry_run": false, "confirm": true}``.
  Refused with HTTP 403 on POSIX in the read-only Linux preview.
* ``POST /api/quarantine/actions/<id>/rollback`` — restore one quarantined file.
  Refused with HTTP 403 on POSIX in the read-only Linux preview.

The frontend lives in ``frontend/`` and is served from a fixed allow-list.  It uses
only safe DOM APIs (``createElement``/``textContent``) so filenames and LLM text can
never become markup.

Secrets are never read from files.  A database path may be passed explicitly; when
it is omitted, ``artifacts.database`` is read from the validated Infisical-first
config (``.env`` is rejected as a config path).  No environment values are printed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import re
import sqlite3
import sys
from collections.abc import Iterable, Mapping, Sequence
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, unquote_plus, urlsplit

import triage_executor as executor
import triage_guardrails as guardrails
import triage_identity as content_identity
import triage_linux_preview as linux_preview
import triage_lookup as lookup
import triage_platform as platform
import triage_preview as preview
import triage_schema as schema

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_CONFIG = REPO_ROOT / "config" / "triage.config.json"
DEFAULT_FRONTEND = REPO_ROOT / "frontend"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MAX_BODY_BYTES = 64 * 1024
MAX_PAGE_SIZE = 200
DEFAULT_PAGE_SIZE = 50
MAX_REASON_CHARS = 500
MAX_BULK_DECISIONS = 200
BULK_OVERRIDE_PATH = "/api/decisions/bulk-override"
_SELECTION_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")

VERDICT_VALUES: tuple[str, ...] = ("keep", "quarantine", "review")
DECISION_STATUSES: tuple[str, ...] = (
    "pending",
    "applied",
    "blocked_by_guardrail",
    "dismissed",
)
CATEGORY_VALUES: tuple[str, ...] = (
    "active_project",
    "personal_archive",
    "regenerable_build_artifact",
    "stale_installer_or_download",
    "redundant_backup",
    "ambiguous_data",
)

STATIC_FILES: dict[str, str] = {
    "index.html": "text/html; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
    "style.css": "text/css; charset=utf-8",
}
INDEX_FILE = "index.html"

_CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self'; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})
_DECISION_OVERRIDE_RE = re.compile(r"^/api/decisions/(\d+)/override$")
_BATCH_DETAIL_RE = re.compile(r"^/api/quarantine/batches/(.+)$")
_BATCH_ROLLBACK_RE = re.compile(r"^/api/quarantine/batches/(.+)/rollback$")
_ACTION_ROLLBACK_RE = re.compile(r"^/api/quarantine/actions/(\d+)/rollback$")

logger = logging.getLogger("triage_server")


class ApiError(Exception):
    """An expected API failure that is safe to return to the browser."""

    def __init__(
        self,
        status: int,
        error: str,
        detail: str | None = None,
        *,
        extra: Mapping[str, Any] | None = None,
    ) -> None:
        self.status = int(status)
        self.error = lookup.redact_text(str(error))
        self.detail = lookup.redact_text(detail) if detail else None
        self.extra = lookup.redact_payload(dict(extra or {}))
        super().__init__(self.error)

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"error": self.error}
        if self.detail:
            payload["detail"] = self.detail
        payload.update(self.extra)
        return payload


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #


def _require_rollback_allowed(operation: str) -> None:
    reason = linux_preview.mutation_refusal_reason()
    if reason:
        raise ApiError(403, "mutation_disabled", f"{operation}: {reason}")


def _clean_text(value: Any, limit: int = MAX_REASON_CHARS) -> str:
    if not isinstance(value, str):
        return ""
    text = " ".join(value.replace("\r", " ").replace("\n", " ").split())
    return text[:limit]


def _parse_float(value: str | None, name: str) -> float | None:
    if value is None or value == "":
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError) as error:
        raise ApiError(400, "invalid_filter", f"{name} must be a number") from error
    if not math.isfinite(parsed):
        raise ApiError(400, "invalid_filter", f"{name} must be finite")
    return parsed


def _parse_int(
    value: str | None,
    name: str,
    *,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    if value is None or value == "":
        return default
    try:
        parsed = int(value)
    except (TypeError, ValueError, OverflowError) as error:
        raise ApiError(400, "invalid_filter", f"{name} must be an integer") from error
    if parsed < minimum or parsed > maximum:
        raise ApiError(
            400, "invalid_filter", f"{name} must be between {minimum} and {maximum}"
        )
    return parsed


def _first(query: Mapping[str, Sequence[str]], name: str) -> str | None:
    values = query.get(name)
    if not values:
        return None
    return values[0]


def _like_pattern(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    )
    return f"%{escaped}%"


def _drive_of(path: str) -> str:
    drive = Path(path).drive
    if drive:
        return drive.rstrip(":").upper()
    parts = Path(path).parts
    return str(parts[0]).upper() if parts else ""


def _age_days(mtime_utc: str | None, *, now: datetime | None = None) -> float | None:
    moment = schema.parse_utc_iso(mtime_utc)
    if moment is None:
        return None
    current = now or datetime.now(timezone.utc)
    return round((current - moment).total_seconds() / 86400.0, 1)


@contextmanager
def open_database(db_path: str | Path, *, initialize: bool = False):
    """Open a short-lived connection with WAL and foreign keys enabled."""

    connection = schema.connect_database(db_path, initialize=initialize)
    try:
        yield connection
    finally:
        connection.close()


# --------------------------------------------------------------------------- #
# Summary
# --------------------------------------------------------------------------- #


def build_summary(connection: sqlite3.Connection) -> dict[str, Any]:
    """Return dashboard totals from the inventory and decision tables."""

    files_row = connection.execute(
        "SELECT COUNT(*) AS files, COALESCE(SUM(size_bytes), 0) AS bytes "
        "FROM files WHERE status = 'active'"
    ).fetchone()
    duplicate_row = connection.execute(
        "SELECT COUNT(*) AS groups, "
        "       COALESCE(SUM(reclaimable_bytes), 0) AS reclaimable, "
        "       COALESCE(SUM(size_bytes), 0) AS duplicate_bytes "
        "FROM duplicate_groups"
    ).fetchone()
    quarantine_row = connection.execute(
        "SELECT COUNT(*) AS actions, COALESCE(SUM(size_bytes), 0) AS bytes "
        "FROM quarantine_actions WHERE status = 'quarantined'"
    ).fetchone()
    decision_row = connection.execute(
        "SELECT COUNT(*) AS decisions, "
        "       SUM(CASE WHEN verdict = 'review' AND status = 'pending' "
        "                THEN 1 ELSE 0 END) AS pending_review "
        "FROM triage_decisions"
    ).fetchone()

    by_verdict: dict[str, int] = {value: 0 for value in VERDICT_VALUES}
    by_verdict["unassigned"] = 0
    for row in connection.execute(
        "SELECT verdict, COUNT(*) AS count FROM triage_decisions GROUP BY verdict"
    ):
        by_verdict[str(row["verdict"])] = int(row["count"])

    by_category: dict[str, int] = {}
    for row in connection.execute(
        "SELECT COALESCE(category, 'uncategorized') AS category, COUNT(*) AS count "
        "FROM triage_decisions GROUP BY category ORDER BY count DESC"
    ):
        by_category[str(row["category"])] = int(row["count"])

    by_status: dict[str, int] = {value: 0 for value in DECISION_STATUSES}
    for row in connection.execute(
        "SELECT status, COUNT(*) AS count FROM triage_decisions GROUP BY status"
    ):
        by_status[str(row["status"])] = int(row["count"])

    by_drive: list[dict[str, Any]] = [
        {
            "drive": str(row["drive"] or "?"),
            "files": int(row["files"] or 0),
            "bytes": int(row["bytes"] or 0),
        }
        for row in connection.execute(
            "SELECT UPPER(SUBSTR(abs_path, 1, 1)) AS drive, "
            "       COUNT(*) AS files, COALESCE(SUM(size_bytes), 0) AS bytes "
            "FROM files WHERE status = 'active' GROUP BY drive ORDER BY drive"
        )
    ]

    latest = connection.execute(
        "SELECT run_id, started_at, finished_at, status, files_scanned, "
        "       bytes_scanned, roots_json "
        "FROM scan_runs ORDER BY run_id DESC LIMIT 1"
    ).fetchone()

    return lookup.redact_payload(
        {
            "generated_at": schema.utc_now_iso(),
            "totals": {
                "active_files": int(files_row["files"] or 0),
                "scanned_bytes": int(files_row["bytes"] or 0),
                "duplicate_groups": int(duplicate_row["groups"] or 0),
                "duplicate_bytes": int(duplicate_row["duplicate_bytes"] or 0),
                "reclaimable_bytes": int(duplicate_row["reclaimable"] or 0),
                "quarantined_files": int(quarantine_row["actions"] or 0),
                "quarantined_bytes": int(quarantine_row["bytes"] or 0),
                "decisions": int(decision_row["decisions"] or 0),
                "pending_review": int(decision_row["pending_review"] or 0),
            },
            "by_verdict": by_verdict,
            "by_category": by_category,
            "by_status": by_status,
            "by_drive": by_drive,
            "latest_scan": dict(latest) if latest is not None else None,
        }
    )


# --------------------------------------------------------------------------- #
# Queue
# --------------------------------------------------------------------------- #


def _group_payloads(
    connection: sqlite3.Connection,
    group_ids: Iterable[int],
    *,
    platform_kind: str | None = None,
) -> dict[int, dict[str, Any]]:
    ids = sorted({int(value) for value in group_ids})
    if not ids:
        return {}
    collation = platform.path_collation(
        lookup.resolve_platform_kind(connection, platform_kind)
    )
    placeholders = ",".join("?" for _ in ids)
    meta = {
        int(row["group_id"]): {
            "group_id": int(row["group_id"]),
            "file_count": int(row["file_count"]),
            "size_bytes": int(row["size_bytes"]),
            "reclaimable_bytes": int(row["reclaimable_bytes"]),
            "copies": [],
        }
        for row in connection.execute(
            "SELECT group_id, file_count, size_bytes, reclaimable_bytes "
            f"FROM duplicate_groups WHERE group_id IN ({placeholders})",
            ids,
        )
    }
    rows = connection.execute(
        "SELECT d.group_id, d.verdict, d.confidence, d.reason, d.decision_source, "
        "       d.status AS decision_status, f.file_id, f.abs_path, f.filename, "
        "       f.size_bytes, f.drive_label, f.mtime_utc "
        "FROM triage_decisions d JOIN files f ON f.file_id = d.file_id "
        f"WHERE d.group_id IN ({placeholders}) AND f.status = 'active' "
        f"ORDER BY f.abs_path COLLATE {collation}",
        ids,
    ).fetchall()
    for row in rows:
        group_id = int(row["group_id"])
        if group_id not in meta:
            continue
        meta[group_id]["copies"].append(
            {
                "file_id": int(row["file_id"]),
                "filename": row["filename"],
                "abs_path": row["abs_path"],
                "drive": _drive_of(str(row["abs_path"])),
                "drive_label": row["drive_label"],
                "size_bytes": int(row["size_bytes"] or 0),
                "mtime_utc": row["mtime_utc"],
                "verdict": row["verdict"],
                "confidence": float(row["confidence"] or 0.0),
                "reason": row["reason"],
                "decision_source": row["decision_source"],
                "decision_status": row["decision_status"],
                "kept": row["verdict"] == "keep",
            }
        )
    return meta


_QUEUE_SELECT = (
    "SELECT d.decision_id, d.file_id, d.group_id, d.verdict, d.confidence, "
    "       d.category, d.reason, d.decision_source, d.target_type, "
    "       d.status AS decision_status, d.updated_at AS decision_updated_at, "
    "       d.source_content_generation, d.source_content_identity, "
    "       f.abs_path, f.parent_dir, f.filename, f.size_bytes, f.mtime_utc, "
    "       f.drive_label, f.status AS file_status, f.content_generation, "
    "       q.batch_id AS quarantine_batch_id, "
    "       q.quarantine_path AS quarantine_path, "
    "       q.moved_at AS quarantined_at "
    "FROM triage_decisions d "
    "JOIN files f ON f.file_id = d.file_id "
    "LEFT JOIN quarantine_actions q "
    "       ON q.file_id = f.file_id AND q.status = 'quarantined' "
)


def _source_identity_digest(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _generation_or_none(value: Any) -> int | None:
    """A stored content generation, or ``None`` when missing or refused."""

    try:
        return content_identity.identity_number("content_generation", value)
    except ValueError:
        return None


def _queue_selection_binding(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "content_generation": _generation_or_none(row["content_generation"]),
        "source_content_generation": _generation_or_none(
            row["source_content_generation"]
        ),
        "source_content_identity_sha256": _source_identity_digest(
            row["source_content_identity"]
        ),
        "decision_updated_at": str(row["decision_updated_at"]),
    }


def _queue_item(row: sqlite3.Row, group: dict[str, Any] | None) -> dict[str, Any]:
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
        "review_binding": _queue_selection_binding(row),
        "abs_path": row["abs_path"],
        "parent_dir": row["parent_dir"],
        "filename": row["filename"],
        "drive": _drive_of(str(row["abs_path"])),
        "drive_label": row["drive_label"],
        "size_bytes": int(row["size_bytes"] or 0),
        "mtime_utc": row["mtime_utc"],
        "age_days": _age_days(row["mtime_utc"]),
        "file_status": row["file_status"],
        "quarantine": (
            {
                "batch_id": row["quarantine_batch_id"],
                "quarantine_path": row["quarantine_path"],
                "moved_at": row["quarantined_at"],
            }
            if row["quarantine_batch_id"] is not None
            else None
        ),
        "group": group,
    }


def query_queue(
    connection: sqlite3.Connection,
    query: Mapping[str, Sequence[str]],
    *,
    platform_kind: str | None = None,
) -> dict[str, Any]:
    """Build a filtered, paginated queue response from parsed query values."""

    verdict = _first(query, "verdict")
    if verdict in (None, "", "all"):
        verdict = None
    elif verdict not in VERDICT_VALUES + ("unassigned",):
        raise ApiError(400, "invalid_filter", "verdict is not recognized")

    category = _first(query, "category") or None
    if category is not None and category not in CATEGORY_VALUES:
        raise ApiError(400, "invalid_filter", "category is not recognized")

    source = _first(query, "source") or None
    if source is not None and source not in ("rule", "llm", "operator"):
        raise ApiError(400, "invalid_filter", "source is not recognized")

    status = _first(query, "status") or None
    if status is not None and status not in DECISION_STATUSES:
        raise ApiError(400, "invalid_filter", "status is not recognized")

    drive = (_first(query, "drive") or "").strip()
    search = (_first(query, "q") or "").strip()
    min_confidence = _parse_float(_first(query, "min_confidence"), "min_confidence")
    max_confidence = _parse_float(_first(query, "max_confidence"), "max_confidence")
    if min_confidence is not None:
        try:
            min_confidence = guardrails.validate_quarantine_min_confidence(
                min_confidence, label="min_confidence"
            )
        except ValueError as error:
            raise ApiError(400, "invalid_filter", str(error)) from error
    if max_confidence is not None and not (0.0 <= max_confidence <= 1.0):
        raise ApiError(400, "invalid_filter", "max_confidence must be between 0 and 1")
    page = _parse_int(
        _first(query, "page"), "page", default=1, minimum=1, maximum=1_000_000
    )
    page_size = _parse_int(
        _first(query, "page_size"),
        "page_size",
        default=DEFAULT_PAGE_SIZE,
        minimum=1,
        maximum=MAX_PAGE_SIZE,
    )

    kind = lookup.resolve_platform_kind(connection, platform_kind)
    sort = (_first(query, "sort") or "confidence").strip().lower()
    sort_columns = {
        "confidence": "d.confidence",
        "size": "f.size_bytes",
        "age": "f.mtime_utc",
        "path": f"f.abs_path COLLATE {platform.path_collation(kind)}",
        "decision": "d.decision_id",
    }
    if sort not in sort_columns:
        raise ApiError(400, "invalid_filter", "sort is not recognized")
    order = (_first(query, "order") or "desc").strip().lower()
    if order not in ("asc", "desc"):
        raise ApiError(400, "invalid_filter", "order must be asc or desc")
    if sort == "confidence":
        order_by = f"d.confidence {order.upper()}, d.decision_id DESC"
    else:
        order_by = f"{sort_columns[sort]} {order.upper()}, d.decision_id DESC"

    clauses: list[str] = []
    params: list[Any] = []
    if verdict is not None:
        clauses.append("d.verdict = ?")
        params.append(verdict)
    if category is not None:
        clauses.append("COALESCE(d.category, 'uncategorized') = ?")
        params.append(category)
    if source is not None:
        clauses.append("d.decision_source = ?")
        params.append(source)
    if status is not None:
        clauses.append("d.status = ?")
        params.append(status)
    if min_confidence is not None:
        clauses.append("d.confidence >= ?")
        params.append(min_confidence)
    if max_confidence is not None:
        clauses.append("d.confidence <= ?")
        params.append(max_confidence)
    if drive:
        normalized = drive.rstrip(":").upper()
        if len(normalized) == 1:
            clauses.append(
                "(UPPER(SUBSTR(f.abs_path, 1, 1)) = ? "
                " OR UPPER(COALESCE(f.drive_label, '')) = ?)"
            )
            params.extend([normalized, normalized])
        else:
            clauses.append("UPPER(COALESCE(f.drive_label, '')) = ?")
            params.append(normalized)
    if search:
        pattern = _like_pattern(search)
        clauses.append(
            "(f.filename LIKE ? ESCAPE '\\' OR f.abs_path LIKE ? ESCAPE '\\')"
        )
        params.extend([pattern, pattern])

    where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    total = int(
        connection.execute(
            "SELECT COUNT(*) AS count FROM triage_decisions d "
            "JOIN files f ON f.file_id = d.file_id" + where,
            params,
        ).fetchone()["count"]
    )
    offset = (page - 1) * page_size
    rows = connection.execute(
        _QUEUE_SELECT + where + f" ORDER BY {order_by} LIMIT ? OFFSET ?",
        params + [page_size, offset],
    ).fetchall()

    groups = _group_payloads(
        connection,
        (int(row["group_id"]) for row in rows if row["group_id"] is not None),
        platform_kind=kind,
    )
    items = [
        _queue_item(row, groups.get(int(row["group_id"])) if row["group_id"] else None)
        for row in rows
    ]
    total_pages = max(1, math.ceil(total / page_size)) if total else 0
    return {
        "items": items,
        "page": page,
        "page_size": page_size,
        "total": total,
        "total_pages": total_pages,
        "filters": {
            "verdict": verdict,
            "category": category,
            "drive": drive or None,
            "source": source,
            "status": status,
            "q": search or None,
            "min_confidence": min_confidence,
            "max_confidence": max_confidence,
            "sort": sort,
            "order": order,
        },
    }


# --------------------------------------------------------------------------- #
# Override
# --------------------------------------------------------------------------- #


def _load_decision_item(
    connection: sqlite3.Connection, decision_id: int
) -> dict[str, Any] | None:
    row = connection.execute(
        _QUEUE_SELECT + " WHERE d.decision_id = ?", (int(decision_id),)
    ).fetchone()
    if row is None:
        return None
    group = None
    if row["group_id"] is not None:
        group = _group_payloads(connection, [int(row["group_id"])]).get(
            int(row["group_id"])
        )
    return _queue_item(row, group)


def _record_operator_rule(
    path: Path,
    *,
    prefix: str,
    verdict: str,
    decision_id: int,
) -> dict[str, Any]:
    record = {
        "path_prefix": prefix,
        "verdict": verdict,
        "created_at": schema.utc_now_iso(),
        "source_decision_id": int(decision_id),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    return record


def _require_binding(row: sqlite3.Row, decision_id: int) -> tuple[int, str]:
    """The decision binding for one inventory row, or the 409 refusal."""

    binding = content_identity.try_decision_binding(row)
    if binding is None:
        raise ApiError(
            409,
            "identity_unavailable",
            f"decision {decision_id}: inventory content identity is malformed; "
            "operator review required",
            extra={"decision_id": int(decision_id)},
        )
    return binding


def _require_reviewed_binding(
    row: sqlite3.Row, decision_id: int
) -> tuple[int, str]:
    """:func:`_require_binding`, also refusing a malformed stored generation."""

    stored = row["source_content_generation"]
    if stored is not None and _generation_or_none(stored) is None:
        raise ApiError(
            409,
            "identity_unavailable",
            f"decision {decision_id}: stored content generation is malformed; "
            "operator review required",
            extra={"decision_id": int(decision_id)},
        )
    return _require_binding(row, decision_id)


def override_decision(
    connection: sqlite3.Connection,
    decision_id: int,
    payload: Mapping[str, Any],
    *,
    rules_path: Path | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
) -> dict[str, Any]:
    """Apply an operator verdict without weakening the executor's guardrails."""

    if not isinstance(payload, Mapping):
        raise ApiError(400, "invalid_body", "JSON body must be an object")

    verdict = payload.get("verdict")
    if not isinstance(verdict, str) or verdict not in VERDICT_VALUES:
        raise ApiError(400, "invalid_verdict", "verdict must be keep, quarantine, or review")

    category = payload.get("category")
    if category is not None and category not in CATEGORY_VALUES:
        raise ApiError(400, "invalid_category", "category is not recognized")

    save_rule = payload.get("save_rule", False)
    if not isinstance(save_rule, bool):
        raise ApiError(400, "invalid_body", "save_rule must be a boolean")

    try:
        with schema.writer_lock(connection):
            row = connection.execute(
                "SELECT d.decision_id, d.verdict, d.status, d.category, d.reason, "
                "       f.file_id, f.drive_serial, f.rel_path, f.abs_path, "
                "       f.filename, f.size_bytes, f.mtime_utc, f.ctime_utc, "
                "       f.inode_id, f.nlink, f.full_hash, f.content_generation, "
                "       f.status AS file_status "
                "FROM triage_decisions d JOIN files f ON f.file_id = d.file_id "
                "WHERE d.decision_id = ?",
                (int(decision_id),),
            ).fetchone()
            if row is None:
                raise ApiError(404, "not_found", "decision does not exist")
            if row["status"] == "applied" or row["file_status"] == "quarantined":
                raise ApiError(
                    409, "already_applied", "this decision has already been executed"
                )

            abs_path = str(row["abs_path"])
            if verdict == "quarantine":
                guard_result = guardrails.check_guarded_path(
                    abs_path,
                    policy=policy,
                    allow_missing=True,
                )
                if not guard_result.safe:
                    raise ApiError(409, "blocked_by_guardrail", guard_result.reason)

            rule_prefix: str | None = None
            if save_rule:
                prefix_value = payload.get("path_prefix")
                if prefix_value is None:
                    rule_prefix = str(Path(abs_path).parent)
                elif isinstance(prefix_value, str):
                    rule_prefix = _clean_text(prefix_value, limit=1000)
                else:
                    raise ApiError(400, "invalid_body", "path_prefix must be text")
                if not rule_prefix or len(rule_prefix) > 1000 or "\x00" in rule_prefix:
                    raise ApiError(400, "invalid_body", "path_prefix is not usable")

            operator_reason = _clean_text(payload.get("reason"))
            if not operator_reason:
                operator_reason = f"operator changed {row['verdict']} to {verdict}"
            reason = guardrails.redact_text(
                f"operator: {operator_reason}"
            )[:MAX_REASON_CHARS]
            confidence = 1.0 if verdict in ("keep", "quarantine") else 0.0
            effective_category = category if category is not None else row["category"]
            now_iso = schema.utc_now_iso()
            source_generation, source_identity = _require_binding(row, decision_id)

            with connection:
                connection.execute(
                    "UPDATE triage_decisions SET verdict = ?, confidence = ?, "
                    "category = ?, reason = ?, decision_source = 'operator', "
                    "target_type = COALESCE(target_type, 'file'), status = 'pending', "
                    "source_content_generation = ?, source_content_identity = ?, "
                    "updated_at = ? WHERE decision_id = ?",
                    (
                        verdict,
                        confidence,
                        effective_category,
                        reason,
                        source_generation,
                        source_identity,
                        now_iso,
                        int(decision_id),
                    ),
                )

            response: dict[str, Any] = {
                "decision": _load_decision_item(connection, int(decision_id)),
                "rule_saved": False,
            }
            if save_rule and rule_prefix is not None and rules_path is not None:
                response["rule"] = _record_operator_rule(
                    rules_path,
                    prefix=rule_prefix,
                    verdict=verdict,
                    decision_id=int(decision_id),
                )
                response["rule_saved"] = True
            return response
    except schema.WriterLockBusy as error:
        raise ApiError(409, "busy", str(error)) from error


def _bulk_selections(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw_selections = payload.get("selections")
    if not isinstance(raw_selections, list) or not raw_selections:
        raise ApiError(
            400,
            "invalid_selections",
            "selections must be a non-empty list of reviewed decision bindings",
        )
    if len(raw_selections) > MAX_BULK_DECISIONS:
        raise ApiError(
            400,
            "invalid_selections",
            f"selections may contain at most {MAX_BULK_DECISIONS} items",
        )
    selections: list[dict[str, Any]] = []
    seen: set[int] = set()
    for item in raw_selections:
        if not isinstance(item, Mapping):
            raise ApiError(
                400,
                "invalid_selections",
                "every selection must be an object",
            )
        decision_id = item.get("decision_id")
        if (
            isinstance(decision_id, bool)
            or not isinstance(decision_id, int)
            or decision_id < 1
        ):
            raise ApiError(
                400,
                "invalid_selections",
                "every selection decision_id must be a positive integer",
            )
        if decision_id in seen:
            raise ApiError(
                400,
                "invalid_selections",
                "selections must not contain duplicate decision ids",
            )
        content_generation = item.get("content_generation")
        if (
            isinstance(content_generation, bool)
            or not isinstance(content_generation, int)
            or content_generation < 1
        ):
            raise ApiError(
                400,
                "invalid_selections",
                "every selection must include the reviewed content_generation",
            )
        source_generation = item.get("source_content_generation")
        if source_generation is not None and (
            isinstance(source_generation, bool)
            or not isinstance(source_generation, int)
            or source_generation < 1
        ):
            raise ApiError(
                400,
                "invalid_selections",
                "source_content_generation must be a positive integer or null",
            )
        identity_digest = item.get("source_content_identity_sha256")
        if identity_digest is not None and (
            not isinstance(identity_digest, str)
            or _SELECTION_DIGEST_RE.fullmatch(identity_digest) is None
        ):
            raise ApiError(
                400,
                "invalid_selections",
                "source_content_identity_sha256 must be a lowercase SHA-256 hex digest or null",
            )
        decision_updated_at = item.get("decision_updated_at")
        if not isinstance(decision_updated_at, str) or not decision_updated_at:
            raise ApiError(
                400,
                "invalid_selections",
                "every selection must include decision_updated_at",
            )
        seen.add(decision_id)
        selections.append(
            {
                "decision_id": decision_id,
                "content_generation": content_generation,
                "source_content_generation": source_generation,
                "source_content_identity_sha256": identity_digest,
                "decision_updated_at": decision_updated_at,
            }
        )
    return selections


def _selection_mismatch_reason(
    selection: Mapping[str, Any], row: sqlite3.Row
) -> str:
    current = _queue_selection_binding(row)
    for field in (
        "content_generation",
        "source_content_generation",
        "source_content_identity_sha256",
        "decision_updated_at",
    ):
        if selection.get(field) != current[field]:
            return field
    return ""


def bulk_override_decisions(
    connection: sqlite3.Connection,
    payload: Mapping[str, Any],
    *,
    rules_path: Path | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
) -> dict[str, Any]:
    """Apply one operator verdict to reviewed pending decisions, all-or-nothing.

    Each selection carries the content generation, decision content binding,
    and decision timestamp the operator reviewed.  Any replacement, rescan, or
    concurrent decision change since selection is refused with ``409`` before
    any write.  Every ID is validated before any write.  Quarantine targets are
    re-checked against the shared guardrail contract for every selected decision
    before a single pending operator decision is written.  This endpoint never
    moves, quarantines, or deletes a file; execution remains a separate CLI
    step.
    """

    if not isinstance(payload, Mapping):
        raise ApiError(400, "invalid_body", "JSON body must be an object")
    selections = _bulk_selections(payload)
    selection_by_id = {
        int(selection["decision_id"]): selection for selection in selections
    }
    decision_ids = [int(selection["decision_id"]) for selection in selections]

    verdict = payload.get("verdict")
    if not isinstance(verdict, str) or verdict not in VERDICT_VALUES:
        raise ApiError(
            400, "invalid_verdict", "verdict must be keep, quarantine, or review"
        )
    category = payload.get("category")
    if category is not None and category not in CATEGORY_VALUES:
        raise ApiError(400, "invalid_category", "category is not recognized")
    save_rule = payload.get("save_rule", False)
    if not isinstance(save_rule, bool):
        raise ApiError(400, "invalid_body", "save_rule must be a boolean")
    custom_prefix: str | None = None
    if payload.get("path_prefix") is not None:
        raw_prefix = payload.get("path_prefix")
        if not isinstance(raw_prefix, str):
            raise ApiError(400, "invalid_body", "path_prefix must be text")
        candidate = _clean_text(raw_prefix, limit=1000)
        if not candidate or len(candidate) > 1000 or "\x00" in candidate:
            raise ApiError(400, "invalid_body", "path_prefix is not usable")
        custom_prefix = candidate

    operator_reason = _clean_text(payload.get("reason"))

    try:
        with schema.writer_lock(connection):
            placeholders = ",".join("?" for _ in decision_ids)
            rows = connection.execute(
                "SELECT d.decision_id, d.file_id, d.verdict, d.status, d.category, "
                "       d.reason, d.updated_at AS decision_updated_at, "
                "       d.source_content_generation, d.source_content_identity, "
                "       f.drive_serial, f.rel_path, f.abs_path, "
                "       f.filename, f.size_bytes, f.mtime_utc, f.ctime_utc, "
                "       f.inode_id, f.nlink, f.full_hash, f.content_generation, "
                "       f.status AS file_status "
                "FROM triage_decisions d JOIN files f ON f.file_id = d.file_id "
                f"WHERE d.decision_id IN ({placeholders})",
                decision_ids,
            ).fetchall()
            by_id = {int(row["decision_id"]): row for row in rows}
            missing = [value for value in decision_ids if value not in by_id]
            if missing:
                raise ApiError(
                    404,
                    "not_found",
                    "one or more decisions do not exist",
                    extra={"missing_ids": missing},
                )

            bindings: dict[int, tuple[int, str]] = {}
            for decision_id in decision_ids:
                row = by_id[decision_id]
                if row["status"] == "applied" or row["file_status"] == "quarantined":
                    raise ApiError(
                        409,
                        "already_applied",
                        f"decision {decision_id} has already been executed",
                        extra={"decision_id": decision_id},
                    )
                if row["status"] != "pending":
                    raise ApiError(
                        409,
                        "not_pending",
                        f"decision {decision_id} is not pending",
                        extra={"decision_id": decision_id},
                    )
                bindings[decision_id] = _require_reviewed_binding(row, decision_id)
                if _selection_mismatch_reason(
                    selection_by_id[decision_id], row
                ):
                    raise ApiError(
                        409,
                        "stale_selection",
                        f"decision {decision_id} changed since it was selected; "
                        "refresh the queue and re-review it",
                        extra={"decision_id": decision_id},
                    )
                if verdict == "quarantine":
                    guard_result = guardrails.check_guarded_path(
                        str(row["abs_path"]),
                        policy=policy,
                        allow_missing=True,
                    )
                    if not guard_result.safe:
                        raise ApiError(
                            409,
                            "blocked_by_guardrail",
                            f"decision {decision_id}: {guard_result.reason}",
                            extra={"decision_id": decision_id},
                        )

            rule_prefixes: list[tuple[int, str]] = []
            if save_rule:
                for decision_id in decision_ids:
                    row = by_id[decision_id]
                    if custom_prefix is not None:
                        prefix = custom_prefix
                    else:
                        prefix = str(Path(str(row["abs_path"])).parent)
                    if not prefix or len(prefix) > 1000 or "\x00" in prefix:
                        raise ApiError(
                            400, "invalid_body", "path_prefix is not usable"
                        )
                    rule_prefixes.append((decision_id, prefix))

            now_iso = schema.utc_now_iso()
            updates: list[tuple[Any, ...]] = []
            for decision_id in decision_ids:
                row = by_id[decision_id]
                reason_text = operator_reason or (
                    f"operator changed {row['verdict']} to {verdict}"
                )
                reason = guardrails.redact_text(
                    f"operator: {reason_text}"
                )[:MAX_REASON_CHARS]
                confidence = 1.0 if verdict in ("keep", "quarantine") else 0.0
                effective_category = (
                    category if category is not None else row["category"]
                )
                source_generation, source_identity = bindings[decision_id]
                updates.append(
                    (
                        verdict,
                        confidence,
                        effective_category,
                        reason,
                        source_generation,
                        source_identity,
                        now_iso,
                        decision_id,
                    )
                )

            with connection:
                connection.executemany(
                    "UPDATE triage_decisions SET verdict = ?, confidence = ?, "
                    "category = ?, reason = ?, decision_source = 'operator', "
                    "target_type = COALESCE(target_type, 'file'), "
                    "status = 'pending', source_content_generation = ?, "
                    "source_content_identity = ?, updated_at = ? "
                    "WHERE decision_id = ?",
                    updates,
                )

            rules: list[dict[str, Any]] = []
            if save_rule and rules_path is not None:
                for decision_id, prefix in rule_prefixes:
                    rules.append(
                        _record_operator_rule(
                            rules_path,
                            prefix=prefix,
                            verdict=verdict,
                            decision_id=decision_id,
                        )
                    )
            return {
                "count": len(decision_ids),
                "decisions": [
                    _load_decision_item(connection, decision_id)
                    for decision_id in decision_ids
                ],
                "rule_saved": bool(rules),
                "rules": rules,
            }
    except schema.WriterLockBusy as error:
        raise ApiError(409, "busy", str(error)) from error


# --------------------------------------------------------------------------- #
# Quarantine inspection / rollback
# --------------------------------------------------------------------------- #


def _validated_batch_id(batch_id: Any) -> str:
    try:
        return executor.validate_batch_id(batch_id)
    except ValueError as error:
        raise ApiError(400, "invalid_batch", str(error)) from error


def list_quarantine_batches(connection: sqlite3.Connection) -> dict[str, Any]:
    batches = executor.list_batches(connection)
    totals = connection.execute(
        "SELECT status, COUNT(*) AS count, COALESCE(SUM(size_bytes), 0) AS bytes "
        "FROM quarantine_actions GROUP BY status"
    ).fetchall()
    return {
        "batches": batches,
        "status_totals": {
            str(row["status"]): {
                "actions": int(row["count"] or 0),
                "bytes": int(row["bytes"] or 0),
            }
            for row in totals
        },
    }


def _action_payload(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "action_id": int(row["action_id"]),
        "batch_id": row["batch_id"],
        "file_id": int(row["file_id"]) if row["file_id"] is not None else None,
        "original_path": row["original_path"],
        "quarantine_path": row["quarantine_path"],
        "drive": _drive_of(str(row["original_path"])),
        "size_bytes": int(row["size_bytes"] or 0),
        "decision_source": row["decision_source"],
        "confidence": float(row["confidence"] or 0.0),
        "reason": row["reason"],
        "status": row["status"],
        "moved_at": row["moved_at"],
        "restored_at": row["restored_at"],
        "purged_at": row["purged_at"],
    }


def quarantine_batch_detail(
    connection: sqlite3.Connection, batch_id: str
) -> dict[str, Any]:
    validated_batch = _validated_batch_id(batch_id)
    rows = connection.execute(
        "SELECT * FROM quarantine_actions WHERE batch_id = ? ORDER BY action_id",
        (validated_batch,),
    ).fetchall()
    if not rows:
        raise ApiError(404, "not_found", "quarantine batch does not exist")
    return {
        "batch_id": validated_batch,
        "actions": [_action_payload(row) for row in rows],
    }


def _rollback_options(payload: Mapping[str, Any]) -> tuple[bool, bool]:
    dry_run = payload.get("dry_run", True)
    confirm = payload.get("confirm", False)
    if not isinstance(dry_run, bool) or not isinstance(confirm, bool):
        raise ApiError(400, "invalid_body", "dry_run and confirm must be booleans")
    if dry_run is False and not confirm:
        raise ApiError(
            400,
            "approval_required",
            "a real restore requires both dry_run=false and confirm=true",
        )
    return dry_run, confirm


def rollback_batch(
    connection: sqlite3.Connection,
    batch_id: str,
    payload: Mapping[str, Any],
    *,
    policy: guardrails.GuardrailPolicy | None = None,
) -> dict[str, Any]:
    _require_rollback_allowed("rollback-batch")
    validated_batch = _validated_batch_id(batch_id)
    dry_run, _confirm = _rollback_options(payload)
    try:
        result = executor.rollback_batch(
            connection, validated_batch, dry_run=dry_run, policy=policy
        )
    except schema.WriterLockBusy as error:
        raise ApiError(409, "busy", str(error)) from error
    return {"dry_run": dry_run, "result": result.as_dict()}


def rollback_action(
    connection: sqlite3.Connection,
    action_id: int,
    payload: Mapping[str, Any],
    *,
    policy: guardrails.GuardrailPolicy | None = None,
) -> dict[str, Any]:
    _require_rollback_allowed("rollback-action")
    dry_run, _confirm = _rollback_options(payload)
    row = connection.execute(
        "SELECT * FROM quarantine_actions WHERE action_id = ? AND status = 'quarantined'",
        (int(action_id),),
    ).fetchone()
    if row is None:
        raise ApiError(404, "not_found", "live quarantine action does not exist")
    try:
        result = executor.rollback_path(
            connection, str(row["original_path"]), dry_run=dry_run, policy=policy
        )
    except schema.WriterLockBusy as error:
        raise ApiError(409, "busy", str(error)) from error
    return {
        "dry_run": dry_run,
        "action": _action_payload(row),
        "result": result.as_dict(),
    }


# --------------------------------------------------------------------------- #
# HTTP server
# --------------------------------------------------------------------------- #


class TriageHTTPServer(ThreadingHTTPServer):
    """Threaded loopback server carrying the console configuration."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        *,
        db_path: str | Path,
        static_dir: str | Path,
        rules_path: str | Path | None,
        policy: guardrails.GuardrailPolicy | None = None,
    ) -> None:
        super().__init__(address, handler)
        self.db_path = str(db_path)
        self.static_dir = Path(static_dir).resolve()
        self.rules_path = Path(rules_path) if rules_path is not None else None
        self.policy = policy


class TriageRequestHandler(BaseHTTPRequestHandler):
    """Request router with loopback, origin, and static-file allow-list checks."""

    server_version = "TriageConsole/1.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    server: TriageHTTPServer
    _body_drained = False

    # -- entry points ---------------------------------------------------- #

    def parse_request(self) -> bool:
        self._body_drained = False
        return super().parse_request()

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        try:
            self._check_host()
            parts = urlsplit(self.path)
            path = unquote(parts.path)
            if path.startswith("/api/"):
                query = parse_qs(parts.query, keep_blank_values=True)
                self._route_get(path, query)
            else:
                self._serve_static(path)
        except ApiError as error:
            self._send_json(error.status, error.as_dict())
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as error:  # noqa: BLE001 - boundary must not leak internals
            self._internal_error(error)

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        try:
            self._check_host()
            self._check_origin()
            parts = urlsplit(self.path)
            path = unquote(parts.path)
            if not path.startswith("/api/"):
                raise ApiError(404, "not_found", "unknown endpoint")
            payload = self._read_json()
            self._route_post(path, payload)
        except ApiError as error:
            self._send_json(error.status, error.as_dict())
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as error:  # noqa: BLE001 - boundary must not leak internals
            self._internal_error(error)

    def do_HEAD(self) -> None:  # noqa: N802 - http.server API
        try:
            self._check_host()
            self._send_json(405, {"error": "method_not_allowed"})
        except ApiError as error:
            self._send_json(error.status, error.as_dict())
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as error:  # noqa: BLE001 - boundary must not leak internals
            self._internal_error(error)

    def do_OPTIONS(self) -> None:  # noqa: N802 - http.server API
        try:
            self._check_host()
            self._send_json(405, {"error": "method_not_allowed"})
        except ApiError as error:
            self._send_json(error.status, error.as_dict())
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as error:  # noqa: BLE001 - boundary must not leak internals
            self._internal_error(error)

    # -- security checks -------------------------------------------------- #

    def _check_host(self) -> None:
        host = self.headers.get("Host", "")
        hostname = self._hostname(host)
        if hostname not in _LOOPBACK_HOSTS:
            raise ApiError(403, "forbidden_host", "Host header must be loopback")

    def _check_origin(self) -> None:
        origin = self.headers.get("Origin")
        if not origin:
            raise ApiError(
                403, "forbidden_origin", "writes require a loopback Origin header"
            )
        parsed = urlsplit(origin)
        if parsed.scheme not in ("http", "https") or parsed.hostname not in _LOOPBACK_HOSTS:
            raise ApiError(403, "forbidden_origin", "cross-origin writes are not allowed")

    @staticmethod
    def _hostname(value: str) -> str:
        text = (value or "").strip()
        if text.startswith("["):
            end = text.find("]")
            return text[1:end].lower() if end > 0 else ""
        return text.rsplit(":", 1)[0].strip().lower()

    # -- request parsing -------------------------------------------------- #

    def _read_json(self) -> dict[str, Any]:
        content_type = (
            self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        )
        if content_type != "application/json":
            self._discard_body()
            raise ApiError(415, "unsupported_media_type", "send application/json")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as error:
            raise ApiError(400, "invalid_body", "Content-Length is invalid") from error
        if length < 0 or length > MAX_BODY_BYTES:
            self.close_connection = True
            raise ApiError(413, "payload_too_large", "request body is too large")
        raw = self.rfile.read(length) if length else b""
        self._body_drained = True
        if not raw:
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ApiError(400, "invalid_json", "request body is not valid JSON") from error
        if not isinstance(parsed, dict):
            raise ApiError(400, "invalid_body", "request body must be a JSON object")
        return parsed

    def _discard_body(self) -> None:
        """Consume a small rejected request body so keep-alive parsing stays sane.

        Closing a socket with unread request bytes makes Windows send a TCP reset
        that can discard the error response we just wrote; draining the bounded
        body first keeps the JSON error deliverable.
        """

        if self._body_drained:
            return
        self._body_drained = True
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if 0 < length <= MAX_BODY_BYTES:
            try:
                self.rfile.read(length)
            except OSError:
                return
        elif length > MAX_BODY_BYTES:
            self.close_connection = True

    # -- routing --------------------------------------------------------- #

    def _route_get(
        self, path: str, query: Mapping[str, Sequence[str]]
    ) -> None:
        if path == "/api/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "host": DEFAULT_HOST,
                    "database": Path(self.server.db_path).name,
                },
            )
            return
        if path == "/api/summary":
            with open_database(self.server.db_path) as connection:
                self._send_json(200, build_summary(connection))
            return
        if path == "/api/queue":
            with open_database(self.server.db_path) as connection:
                self._send_json(200, query_queue(connection, query))
            return
        if path == "/api/preview":
            min_confidence = _parse_float(
                _first(query, "min_confidence"), "min_confidence"
            )
            if min_confidence is None:
                min_confidence = executor.DEFAULT_MIN_CONFIDENCE
            try:
                min_confidence = guardrails.validate_quarantine_min_confidence(
                    min_confidence, label="min_confidence"
                )
            except ValueError as error:
                raise ApiError(400, "invalid_filter", str(error)) from error
            limit_text = _first(query, "limit")
            limit = (
                _parse_int(
                    limit_text,
                    "limit",
                    default=0,
                    minimum=0,
                    maximum=1_000_000,
                )
                if limit_text not in (None, "")
                else None
            )
            group_by = (_first(query, "group_by") or "all").strip()
            if group_by != "all" and group_by not in preview.GROUP_DIMENSIONS:
                raise ApiError(400, "invalid_filter", "group_by is not recognized")
            connection = schema.connect_readonly_database(self.server.db_path)
            try:
                try:
                    payload_preview = preview.build_cleanup_preview(
                        connection,
                        min_confidence=min_confidence,
                        policy=self.server.policy,
                        limit=limit,
                        group_by=group_by,
                    )
                except ValueError as error:
                    raise ApiError(400, "invalid_filter", str(error)) from error
            finally:
                connection.close()
            self._send_json(200, payload_preview)
            return
        if path == "/api/find":
            find_params = {
                name: _first(query, name)
                for name in query
                if name != "stale_after_days"
            }
            stale_text = _first(query, "stale_after_days")
            stale_after_days: Any = (
                lookup.DEFAULT_STALE_AFTER_DAYS
                if stale_text is None or not stale_text.strip()
                else stale_text
            )
            try:
                connection = schema.connect_readonly_database(self.server.db_path)
            except FileNotFoundError as error:
                raise ApiError(
                    404,
                    "database_not_found",
                    "inventory database not found",
                ) from error
            try:
                payload_find = lookup.find_files(
                    connection,
                    find_params,
                    stale_after_days=stale_after_days,
                    policy=self.server.policy,
                )
            except lookup.InvalidQueryError as error:
                raise ApiError(
                    400,
                    "invalid_query",
                    error.message,
                    extra={"param": error.param},
                ) from error
            finally:
                connection.close()
            self._send_json(200, payload_find)
            return
        if path == "/api/quarantine/batches":
            with open_database(self.server.db_path) as connection:
                self._send_json(200, list_quarantine_batches(connection))
            return
        match = _BATCH_DETAIL_RE.fullmatch(path)
        if match:
            batch_id = _validated_batch_id(match.group(1))
            with open_database(self.server.db_path) as connection:
                self._send_json(200, quarantine_batch_detail(connection, batch_id))
            return
        raise ApiError(404, "not_found", "unknown endpoint")

    def _route_post(self, path: str, payload: Mapping[str, Any]) -> None:
        if path == BULK_OVERRIDE_PATH:
            with open_database(self.server.db_path) as connection:
                response = bulk_override_decisions(
                    connection,
                    payload,
                    rules_path=self.server.rules_path,
                    policy=self.server.policy,
                )
            self._send_json(200, response)
            return

        match = _DECISION_OVERRIDE_RE.fullmatch(path)
        if match:
            with open_database(self.server.db_path) as connection:
                response = override_decision(
                    connection,
                    int(match.group(1)),
                    payload,
                    rules_path=self.server.rules_path,
                    policy=self.server.policy,
                )
            self._send_json(200, response)
            return

        match = _BATCH_ROLLBACK_RE.fullmatch(path)
        if match:
            _require_rollback_allowed("rollback-batch")
            batch_id = _validated_batch_id(match.group(1))
            with open_database(self.server.db_path) as connection:
                response = rollback_batch(
                    connection,
                    batch_id,
                    payload,
                    policy=self.server.policy,
                )
            self._send_json(200, response)
            return

        match = _ACTION_ROLLBACK_RE.fullmatch(path)
        if match:
            _require_rollback_allowed("rollback-action")
            with open_database(self.server.db_path) as connection:
                response = rollback_action(
                    connection,
                    int(match.group(1)),
                    payload,
                    policy=self.server.policy,
                )
            self._send_json(200, response)
            return

        raise ApiError(404, "not_found", "unknown endpoint")

    # -- static files ----------------------------------------------------- #

    def _serve_static(self, path: str) -> None:
        name = INDEX_FILE if path in ("", "/") else path.lstrip("/")
        content_type = STATIC_FILES.get(name)
        if content_type is None or "/" in name or "\\" in name:
            raise ApiError(404, "not_found", "file not found")
        target = (self.server.static_dir / name).resolve()
        if target.parent != self.server.static_dir or not target.is_file():
            raise ApiError(404, "not_found", "file not found")
        try:
            body = target.read_bytes()
        except OSError as error:
            raise ApiError(404, "not_found", "file not found") from error
        self.send_response(200)
        self._security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(body)

    # -- responses -------------------------------------------------------- #

    def _security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", _CSP)

    def _send_json(self, status: int, payload: Mapping[str, Any]) -> None:
        if int(status) >= 400:
            self._discard_body()
        body = json.dumps(
            lookup.redact_payload(payload),
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
        ).encode("utf-8")
        self.send_response(int(status))
        self._security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if int(status) >= 400:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    def _internal_error(self, error: Exception) -> None:
        logger.error(
            "request failed: %s: %s",
            type(error).__name__,
            lookup.redact_text(str(error)),
        )
        try:
            self._send_json(
                500,
                {"error": "internal_error", "detail": "request failed; see server log"},
            )
        except (BrokenPipeError, ConnectionResetError):
            return

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        decoded = unquote_plus(format % args)
        safe = lookup.redact_text(decoded)
        logger.info("%s", safe)


# --------------------------------------------------------------------------- #
# Factory and CLI
# --------------------------------------------------------------------------- #


def create_server(
    db_path: str | Path,
    *,
    port: int = DEFAULT_PORT,
    host: str = DEFAULT_HOST,
    static_dir: str | Path | None = None,
    rules_path: str | Path | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
) -> TriageHTTPServer:
    """Create a verified loopback-only console server.

    ``host`` is intentionally not a free-form option: anything other than
    ``127.0.0.1`` raises ``ValueError`` so the console can never be exposed on a LAN
    interface by a typo or environment variable.
    """

    if host != DEFAULT_HOST:
        raise ValueError("the review console binds only to 127.0.0.1")

    database = Path(db_path).expanduser().resolve()
    if not database.is_file():
        raise FileNotFoundError(f"database not found: {database}")

    frontend = Path(static_dir).expanduser() if static_dir else DEFAULT_FRONTEND
    frontend = frontend.resolve()
    if not (frontend / INDEX_FILE).is_file():
        raise FileNotFoundError(f"frontend index not found: {frontend / INDEX_FILE}")

    connection = schema.connect_database(database, initialize=False)
    try:
        schema.verify_schema(connection)
    finally:
        connection.close()

    if port < 0 or port > 65535:
        raise ValueError("port must be between 0 and 65535")

    server = TriageHTTPServer(
        (DEFAULT_HOST, int(port)),
        TriageRequestHandler,
        db_path=database,
        static_dir=frontend,
        rules_path=rules_path,
        policy=policy,
    )
    if server.server_address[0] != DEFAULT_HOST:
        server.server_close()
        raise RuntimeError("server did not bind to 127.0.0.1")
    return server


def _load_config(args: argparse.Namespace) -> dict[str, Any]:
    config_name = Path(args.config).name.casefold()
    if config_name == ".env" or config_name.startswith(".env."):
        raise ValueError(
            "refusing to read a .env file; pass config/triage.config.json and "
            "inject secrets with Infisical"
        )
    return guardrails.load_config(args.config)


def _resolve_database(args: argparse.Namespace, config: Mapping[str, Any]) -> Path:
    if args.db:
        return Path(args.db).expanduser().resolve()

    artifacts = config.get("artifacts")
    if not isinstance(artifacts, dict) or not isinstance(artifacts.get("database"), str):
        raise ValueError("config.artifacts.database is required when --db is omitted")
    database = Path(artifacts["database"]).expanduser()
    return database if database.is_absolute() else REPO_ROOT / database


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="triage-server",
        description="local-only web review console for the storage triage engine",
    )
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG),
        help="path to triage.config.json (references only; never a .env file)",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="SQLite database path (default: artifacts.database from config)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help="loopback port (default: 8765; 0 chooses a free port)",
    )
    parser.add_argument(
        "--frontend",
        default=str(DEFAULT_FRONTEND),
        help="directory containing index.html, app.js, and style.css",
    )
    parser.add_argument(
        "--rules",
        default=None,
        help="optional operator rule log (default: <db directory>/operator_rules.jsonl)",
    )
    parser.add_argument(
        "--open",
        action="store_true",
        help="open the console URL in the default browser",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        config = _load_config(args)
        database = _resolve_database(args, config)
        policy = guardrails.policy_from_config(config)
        rules_path = (
            Path(args.rules).expanduser()
            if args.rules
            else database.parent / "operator_rules.jsonl"
        )
        server = create_server(
            database,
            port=args.port,
            static_dir=args.frontend,
            rules_path=rules_path,
            policy=policy,
        )
    except (
        guardrails.ConfigError,
        FileNotFoundError,
        schema.SchemaMigrationError,
        ValueError,
        OSError,
    ) as error:
        print(f"error: {guardrails.redact_text(str(error))}", file=sys.stderr)
        return 1

    host, port = server.server_address[0], server.server_address[1]
    url = f"http://{host}:{port}/"
    print(f"Triage review console: {url}")
    print(f"database: {database}")
    print("bound to loopback only; press Ctrl+C to stop")
    if args.open:
        import webbrowser

        webbrowser.open(url)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
