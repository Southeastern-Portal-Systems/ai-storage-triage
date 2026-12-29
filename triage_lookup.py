"""Read-only metadata lookup contract for the agent-facing ``find`` surface.

Slice B1 defines the query contract only: validated filters, allow-listed sorting,
bounded pagination, NULL-safe metadata projection, and inventory freshness derived
from ``scan_runs``.  Every statement in this module is a ``SELECT``; it never
creates a database, reads file contents or snippets, or mutates SQLite state.
Callers (CLI/loopback API in later slices) own connection lifetime and are
expected to use :func:`triage_schema.connect_readonly_database` or otherwise
guarantee zero writes.

Safety invariants enforced here:

* protected/denied/secret paths (including configured guardrail policy extras)
  and ``files.status = 'missing'`` rows are never returned, even when a filter
  would otherwise select them;
* ``blocked_by_guardrail`` is a ``triage_decisions.status`` value only and is
  filtered through ``decision_status``, never treated as a file status;
* hashes preserve the NULL contract (``None`` means unknown, never coerced to 0);
* credential-shaped strings in output payloads and query errors are redacted at
  the boundary without changing response structure or valid ``param`` names;
* all user input is bound as SQL parameters; sorting/ordering come from
  allow-lists; ``LIKE`` patterns escape ``\\``, ``%``, and ``_``.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import triage_guardrails as guardrails
import triage_platform as platform
import triage_schema as schema

MAX_PAGE_SIZE = 200
MAX_PAGE = 1_000_000
MAX_ABSOLUTE_SIZE = 9_223_372_036_854_775_807
MAX_AGE_DAYS = 365_000.0
CLOCK_SKEW_TOLERANCE_SECONDS = 300.0
DEFAULT_PAGE_SIZE = 50
DEFAULT_SORT = "path"
DEFAULT_ORDER = "asc"
DEFAULT_STALE_AFTER_DAYS = 7.0

FILE_STATUSES = schema.FILE_STATUSES
VERDICT_VALUES: tuple[str, ...] = ("keep", "quarantine", "review", "unassigned")
DECISION_STATUSES: tuple[str, ...] = (
    "pending",
    "applied",
    "blocked_by_guardrail",
    "dismissed",
)
SORT_KEYS: tuple[str, ...] = ("path", "name", "size", "mtime", "confidence")
ORDER_KEYS: tuple[str, ...] = ("asc", "desc")

_ALLOWED_PARAMS = frozenset(
    {
        "q",
        "extension",
        "min_size",
        "max_size",
        "min_age_days",
        "max_age_days",
        "stale_days",
        "drive",
        "status",
        "verdict",
        "category",
        "decision_status",
        "min_confidence",
        "max_confidence",
        "duplicate_only",
        "canonical_only",
        "sort",
        "order",
        "page",
        "page_size",
    }
)

# Windows keeps the v4 sort text byte-for-byte: ``f.abs_path`` relies on the
# column's implicit NOCASE and the filename sort spells NOCASE out.  POSIX pins
# the exact BINARY collation D2-C requires (roadmap §2.3.3).
_SORT_COLUMNS = {
    "path": ("f.abs_path", "f.abs_path COLLATE BINARY"),
    "name": ("f.filename COLLATE NOCASE", "f.filename COLLATE BINARY"),
    "size": ("f.size_bytes", "f.size_bytes"),
    "mtime": ("f.mtime_utc", "f.mtime_utc"),
}


def resolve_platform_kind(
    connection: Any, platform_kind: str | None = None
) -> str:
    """The collation kind a read surface must use (D2-C).

    An explicit ``platform_kind`` wins.  Otherwise the recorded inventory decides:
    the newest ``scan_runs.platform``, with ``NULL`` resolving to ``windows`` (D2-A)
    and an unrecognised stored value failing closed exactly like the v5 triggers.
    """

    if platform_kind is not None:
        if platform_kind not in (
            platform.PLATFORM_WINDOWS,
            platform.PLATFORM_POSIX,
        ):
            raise platform.PlatformError(
                f"unsupported platform kind: {platform_kind!r}"
            )
        return platform_kind
    row = connection.execute(
        "SELECT platform FROM scan_runs "
        "ORDER BY COALESCE(finished_at, started_at) DESC, run_id DESC LIMIT 1"
    ).fetchone()
    stored = None if row is None else row[0]
    if stored is None:
        return platform.PLATFORM_WINDOWS
    if stored not in (platform.PLATFORM_WINDOWS, platform.PLATFORM_POSIX):
        raise platform.PlatformError(f"unsupported scan platform: {stored!r}")
    return str(stored)


_SELECT_SQL = (
    "SELECT f.file_id, f.abs_path, f.filename, f.ext, f.size_bytes, "
    "       f.mtime_utc, f.drive_label, f.partial_hash, f.full_hash, "
    "       f.status AS file_status, "
    "       g.group_id AS duplicate_group_id, "
    "       d.verdict AS decision_verdict, d.category AS decision_category, "
    "       d.confidence AS decision_confidence, d.status AS decision_status "
    "FROM files f "
    "LEFT JOIN duplicate_groups g "
    "       ON g.full_hash = f.full_hash AND f.full_hash IS NOT NULL "
    "LEFT JOIN triage_decisions d ON d.file_id = f.file_id"
)

# Stored inventory timestamps use this sortable UTC format (triage_schema).
_UTC_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"

_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSE_VALUES = frozenset({"0", "false", "no", "off"})
_INT_PATTERN = re.compile(r"^[+-]?\d+$")


_REDACTED = guardrails.REDACTED
_EXTRA_SECRET_KEY_PATTERN = (
    r"(?:[A-Za-z0-9]+[_-])*"
    r"(?:api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|"
    r"client[_-]?secret|secret|token|password|passwd|pwd|auth)"
)
_EXTRA_QUOTED_VALUE = (
    r"""(?P<qv>["'])(?:(?!(?P=qv))[^\\\r\n]|\\[^\r\n]){0,4096}(?P=qv)"""
)
_EXTRA_QUOTED_VALUE_ASSIGNMENT = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?P<key>"
    + _EXTRA_SECRET_KEY_PATTERN
    + r""")(?P<sep>\s{0,32}(?:[:=]|%3[aAdD])\s{0,32})"""
    + _EXTRA_QUOTED_VALUE
)
_EXTRA_UNQUOTED_VALUE_ASSIGNMENT = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?P<key>"
    + _EXTRA_SECRET_KEY_PATTERN
    + r""")(?P<sep>\s{0,32}(?:[:=]|%3[aAdD])\s{0,32})"""
    r"""(?!\[REDACTED\])(?!["'])(?P<val>[^\s,;"'\[\]{}#&]{1,4096})"""
)
_EXTRA_ENCODED_BEARER = re.compile(
    r"(?i)\b(bearer(?:%20|\s|\+)+)([A-Za-z0-9._~+/=-]{8,})"
)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_EXTRA_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        _EXTRA_QUOTED_VALUE_ASSIGNMENT,
        r"\g<key>\g<sep>\g<qv>" + _REDACTED + r"\g<qv>",
    ),
    (
        _EXTRA_UNQUOTED_VALUE_ASSIGNMENT,
        r"\g<key>\g<sep>" + _REDACTED,
    ),
    (
        _EXTRA_ENCODED_BEARER,
        r"\1" + _REDACTED,
    ),
)
_BATCH_ID_KEYS = frozenset({"batch_id", "quarantine_batch_id"})


def redact_text(text: Any) -> str:
    """Redact credential-shaped substrings, including dotted/encoded forms."""

    if not isinstance(text, str):
        return ""
    sanitized = _CONTROL_CHAR_RE.sub(" ", text)
    redacted = guardrails.redact_text(sanitized)
    for pattern, replacement in _EXTRA_REDACTION_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def _is_safe_batch_id(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        from triage_executor_paths import validate_batch_id

        validate_batch_id(value)
    except Exception:
        return False
    return redact_text(value) == value


def _merge_redacted_values(existing: Any, incoming: Any) -> Any:
    """Combine colliding redacted keys without losing aggregate counts."""

    if isinstance(existing, bool) or isinstance(incoming, bool):
        if existing == incoming:
            return existing
        return [existing, incoming]
    if isinstance(existing, (int, float)) and isinstance(incoming, (int, float)):
        return existing + incoming
    if isinstance(existing, Mapping) and isinstance(incoming, Mapping):
        merged = dict(existing)
        for key, value in incoming.items():
            if key in merged:
                merged[key] = _merge_redacted_values(merged[key], value)
            else:
                merged[key] = value
        return merged
    if isinstance(existing, list) and isinstance(incoming, list):
        return [*existing, *incoming]
    if existing == incoming:
        return existing
    return [existing, incoming]


def redact_payload(value: Any, *, preserve_safe_batch_ids: bool = True) -> Any:
    """Recursively redact credential-shaped strings and keys in a payload.

    Non-string scalars are preserved so response contracts and ``freshness``
    fields stay intact.  Mapping keys are redacted too; if two DB-derived keys
    collapse to the same redacted key, numeric aggregate counts are summed.
    Validated batch ids remain unchanged so listing and retrieval agree.
    """

    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        redacted: dict[Any, Any] = {}
        for key, item in value.items():
            safe_key = redact_text(key) if isinstance(key, str) else key
            if (
                preserve_safe_batch_ids
                and key in _BATCH_ID_KEYS
                and _is_safe_batch_id(item)
            ):
                safe_item = item
            else:
                safe_item = redact_payload(
                    item, preserve_safe_batch_ids=preserve_safe_batch_ids
                )
            if safe_key in redacted:
                redacted[safe_key] = _merge_redacted_values(
                    redacted[safe_key], safe_item
                )
            else:
                redacted[safe_key] = safe_item
        return redacted
    if isinstance(value, (list, tuple)):
        return [
            redact_payload(item, preserve_safe_batch_ids=preserve_safe_batch_ids)
            for item in value
        ]
    return value


class InvalidQueryError(ValueError):
    """Raised when a ``find`` query parameter is invalid or out of bounds."""

    def __init__(self, param: str, message: str) -> None:
        self.param = redact_text(str(param))
        self.message = redact_text(str(message))
        super().__init__(f"{self.param}: {self.message}")


@dataclass(frozen=True)
class FindQuery:
    """Validated, normalized parameters for one read-only ``find`` query."""

    q: str | None = None
    extension: str | None = None
    min_size: int | None = None
    max_size: int | None = None
    min_age_days: float | None = None
    max_age_days: float | None = None
    stale_days: float | None = None
    drive: str | None = None
    status: str = "active"
    verdict: str | None = None
    category: str | None = None
    decision_status: str | None = None
    min_confidence: float | None = None
    max_confidence: float | None = None
    duplicate_only: bool = False
    canonical_only: bool = False
    sort: str = DEFAULT_SORT
    order: str = DEFAULT_ORDER
    page: int = 1
    page_size: int = DEFAULT_PAGE_SIZE

    def as_filters(self) -> dict[str, Any]:
        """Return the normalized filter set echoed in query responses."""

        return {
            "q": self.q,
            "extension": self.extension,
            "min_size": self.min_size,
            "max_size": self.max_size,
            "min_age_days": self.min_age_days,
            "max_age_days": self.max_age_days,
            "stale_days": self.stale_days,
            "drive": self.drive,
            "status": self.status,
            "verdict": self.verdict,
            "category": self.category,
            "decision_status": self.decision_status,
            "min_confidence": self.min_confidence,
            "max_confidence": self.max_confidence,
            "duplicate_only": self.duplicate_only,
            "canonical_only": self.canonical_only,
            "sort": self.sort,
            "order": self.order,
            "page": self.page,
            "page_size": self.page_size,
        }


def _is_blank(value: Any) -> bool:
    return value is None or (isinstance(value, str) and value.strip() == "")


def _parse_text(name: str, value: Any) -> str | None:
    if _is_blank(value):
        return None
    if not isinstance(value, str):
        raise InvalidQueryError(name, "must be a string")
    return value


def _parse_int(
    name: str,
    value: Any,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int | None:
    if _is_blank(value):
        return None
    if isinstance(value, bool):
        raise InvalidQueryError(name, "must be an integer")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()
        if not _INT_PATTERN.fullmatch(text):
            raise InvalidQueryError(name, "must be an integer")
        try:
            parsed = int(text)
        except (ValueError, OverflowError) as error:
            raise InvalidQueryError(name, "must be an integer") from error
    else:
        raise InvalidQueryError(name, "must be an integer")
    if minimum is not None and parsed < minimum:
        raise InvalidQueryError(name, f"must be >= {minimum}")
    if maximum is not None and parsed > maximum:
        raise InvalidQueryError(name, f"must be <= {maximum}")
    return parsed


def _parse_float(
    name: str,
    value: Any,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float | None:
    if _is_blank(value):
        return None
    if isinstance(value, bool):
        raise InvalidQueryError(name, "must be a number")
    try:
        if isinstance(value, (int, float)):
            parsed = float(value)
        elif isinstance(value, str):
            parsed = float(value.strip())
        else:
            raise InvalidQueryError(name, "must be a number")
    except (ValueError, OverflowError) as error:
        raise InvalidQueryError(name, "must be a number") from error
    if not math.isfinite(parsed):
        raise InvalidQueryError(name, "must be a finite number")
    if minimum is not None and parsed < minimum:
        raise InvalidQueryError(name, f"must be >= {minimum}")
    if maximum is not None and parsed > maximum:
        raise InvalidQueryError(name, f"must be <= {maximum}")
    return parsed


def _parse_bool(name: str, value: Any) -> bool:
    if _is_blank(value):
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        text = value.strip().lower()
        if text in _TRUE_VALUES:
            return True
        if text in _FALSE_VALUES:
            return False
    raise InvalidQueryError(name, "must be a boolean (true/false)")


def _parse_choice(name: str, value: Any, choices: tuple[str, ...]) -> str | None:
    text = _parse_text(name, value)
    if text is None:
        return None
    normalized = text.strip().lower()
    if normalized not in choices:
        raise InvalidQueryError(
            name, f"must be one of: {', '.join(choices)}"
        )
    return normalized


def _parse_extension(value: Any) -> str | None:
    text = _parse_text("extension", value)
    if text is None:
        return None
    normalized = text.strip().lower()
    if not normalized.startswith("."):
        normalized = f".{normalized}"
    if normalized == "." or any(
        char in normalized for char in "/\\%_ \t\r\n"
    ):
        raise InvalidQueryError("extension", "must be a file extension such as .pdf")
    return normalized


def _parse_drive(value: Any) -> str | None:
    text = _parse_text("drive", value)
    if text is None:
        return None
    normalized = text.strip().upper()
    if normalized.endswith(":"):
        normalized = normalized[:-1]
    if not normalized:
        raise InvalidQueryError("drive", "must be blank or a drive letter/label")
    if len(normalized) == 1:
        if not normalized.isalpha():
            raise InvalidQueryError("drive", "must be a drive letter or label")
        return normalized
    if len(normalized) > 64 or not re.fullmatch(
        r"[A-Z0-9][A-Z0-9 _.\-]*", normalized
    ):
        raise InvalidQueryError("drive", "must be a drive letter or label")
    return normalized


def parse_find_query(params: Mapping[str, Any] | None = None) -> FindQuery:
    """Validate and normalize a raw mapping of ``find`` query parameters.

    Blank/``None`` values are treated as absent.  Unknown parameter names and
    out-of-range or malformed values raise :class:`InvalidQueryError`.
    """

    if params is None:
        params = {}
    if not isinstance(params, Mapping):
        raise InvalidQueryError("query", "parameters must be a mapping")
    unknown = sorted(str(key) for key in params if key not in _ALLOWED_PARAMS)
    if unknown:
        raise InvalidQueryError(
            unknown[0], f"unknown query parameter(s): {', '.join(unknown)}"
        )

    q = _parse_text("q", params.get("q"))
    extension = _parse_extension(params.get("extension"))
    min_size = _parse_int(
        "min_size",
        params.get("min_size"),
        minimum=0,
        maximum=MAX_ABSOLUTE_SIZE,
    )
    max_size = _parse_int(
        "max_size",
        params.get("max_size"),
        minimum=0,
        maximum=MAX_ABSOLUTE_SIZE,
    )
    if min_size is not None and max_size is not None and min_size > max_size:
        raise InvalidQueryError("min_size", "must be <= max_size")
    min_age = _parse_float(
        "min_age_days",
        params.get("min_age_days"),
        minimum=0.0,
        maximum=MAX_AGE_DAYS,
    )
    max_age = _parse_float(
        "max_age_days",
        params.get("max_age_days"),
        minimum=0.0,
        maximum=MAX_AGE_DAYS,
    )
    if min_age is not None and max_age is not None and min_age > max_age:
        raise InvalidQueryError("min_age_days", "must be <= max_age_days")
    stale_days = _parse_float(
        "stale_days",
        params.get("stale_days"),
        minimum=0.0,
        maximum=MAX_AGE_DAYS,
    )
    drive = _parse_drive(params.get("drive"))

    status_text = _parse_text("status", params.get("status"))
    status = "active" if status_text is None else status_text.strip().lower()
    if status not in FILE_STATUSES:
        hint = (
            " (blocked_by_guardrail is a decision status; use decision_status)"
            if status == "blocked_by_guardrail"
            else ""
        )
        raise InvalidQueryError(
            "status",
            f"must be one of: {', '.join(FILE_STATUSES)}{hint}",
        )

    verdict = _parse_choice("verdict", params.get("verdict"), VERDICT_VALUES)
    category = _parse_text("category", params.get("category"))
    if category is not None:
        category = category.strip()
    decision_status = _parse_choice(
        "decision_status", params.get("decision_status"), DECISION_STATUSES
    )
    min_confidence = _parse_float(
        "min_confidence",
        params.get("min_confidence"),
        minimum=0.0,
        maximum=1.0,
    )
    max_confidence = _parse_float(
        "max_confidence",
        params.get("max_confidence"),
        minimum=0.0,
        maximum=1.0,
    )
    if (
        min_confidence is not None
        and max_confidence is not None
        and min_confidence > max_confidence
    ):
        raise InvalidQueryError("min_confidence", "must be <= max_confidence")

    duplicate_only = _parse_bool(
        "duplicate_only", params.get("duplicate_only")
    )
    canonical_only = _parse_bool("canonical_only", params.get("canonical_only"))
    sort = _parse_choice("sort", params.get("sort"), SORT_KEYS) or DEFAULT_SORT
    order = _parse_choice("order", params.get("order"), ORDER_KEYS) or DEFAULT_ORDER
    page = (
        _parse_int("page", params.get("page"), minimum=1, maximum=MAX_PAGE)
        or 1
    )
    page_size = (
        _parse_int(
            "page_size",
            params.get("page_size"),
            minimum=1,
            maximum=MAX_PAGE_SIZE,
        )
        or DEFAULT_PAGE_SIZE
    )
    return FindQuery(
        q=q,
        extension=extension,
        min_size=min_size,
        max_size=max_size,
        min_age_days=min_age,
        max_age_days=max_age,
        stale_days=stale_days,
        drive=drive,
        status=status,
        verdict=verdict,
        category=category,
        decision_status=decision_status,
        min_confidence=min_confidence,
        max_confidence=max_confidence,
        duplicate_only=duplicate_only,
        canonical_only=canonical_only,
        sort=sort,
        order=order,
        page=page,
        page_size=page_size,
    )


def _resolve_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _format_utc(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime(_UTC_FORMAT)


def _age_cutoff(now: datetime, days: float, param: str) -> str:
    try:
        return _format_utc(now - timedelta(days=days))
    except (OverflowError, ValueError, OSError) as error:
        raise InvalidQueryError(param, "is out of range") from error


def _like_pattern(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    )
    return f"%{escaped}%"


def _drive_of(path: str) -> str:
    drive = Path(path).drive
    if drive:
        return drive.rstrip(":").upper()
    match = re.match(r"^([A-Za-z]):", path)
    if match:
        return match.group(1).upper()
    parts = Path(path).parts
    return str(parts[0]).upper() if parts else ""


def _is_hidden_path(
    path: Any,
    *,
    policy: guardrails.GuardrailPolicy | None = None,
) -> bool:
    if not isinstance(path, str) or not path:
        return True
    try:
        blocked, _reason = guardrails.is_protected_path(path, policy=policy)
        if blocked:
            return True
        extra_patterns = (
            policy.extra_secret_patterns if policy is not None else None
        )
        return bool(
            guardrails.is_secret_path(path, extra_patterns=extra_patterns)
        )
    except Exception:
        # Fail closed: an unverifiable path is never surfaced.
        return True


def _build_where(query: FindQuery, *, now: datetime) -> tuple[str, list[Any]]:
    clauses: list[str] = ["f.status <> 'missing'", "f.status = ?"]
    params: list[Any] = [query.status]

    if query.q is not None:
        pattern = _like_pattern(query.q)
        clauses.append(
            "(f.filename LIKE ? ESCAPE '\\' OR f.abs_path LIKE ? ESCAPE '\\')"
        )
        params.extend([pattern, pattern])

    if query.extension is not None:
        clauses.append("f.ext = ?")
        params.append(query.extension)

    if query.min_size is not None:
        clauses.append("f.size_bytes >= ?")
        params.append(query.min_size)
    if query.max_size is not None:
        clauses.append("f.size_bytes <= ?")
        params.append(query.max_size)

    age_candidates: list[tuple[float, str]] = []
    if query.min_age_days is not None:
        age_candidates.append((query.min_age_days, "min_age_days"))
    if query.stale_days is not None:
        age_candidates.append((query.stale_days, "stale_days"))
    if age_candidates:
        days, param = max(age_candidates, key=lambda item: item[0])
        clauses.append("f.mtime_utc <= ?")
        params.append(_age_cutoff(now, days, param))
    if query.max_age_days is not None:
        clauses.append("f.mtime_utc >= ?")
        params.append(_age_cutoff(now, query.max_age_days, "max_age_days"))

    if query.drive is not None:
        if len(query.drive) == 1:
            clauses.append(
                "(UPPER(SUBSTR(f.abs_path, 1, 1)) = ? "
                " OR UPPER(COALESCE(f.drive_label, '')) = ?)"
            )
            params.extend([query.drive, query.drive])
        else:
            clauses.append("UPPER(COALESCE(f.drive_label, '')) = ?")
            params.append(query.drive)

    if query.verdict is not None:
        clauses.append("d.verdict = ?")
        params.append(query.verdict)
    if query.category is not None:
        if query.category == "uncategorized":
            clauses.append(
                "d.decision_id IS NOT NULL AND d.category IS NULL"
            )
        else:
            clauses.append("d.category = ?")
            params.append(query.category)
    if query.decision_status is not None:
        clauses.append("d.status = ?")
        params.append(query.decision_status)
    if query.min_confidence is not None:
        clauses.append("d.confidence >= ?")
        params.append(query.min_confidence)
    if query.max_confidence is not None:
        clauses.append("d.confidence <= ?")
        params.append(query.max_confidence)

    if query.duplicate_only:
        clauses.append("g.group_id IS NOT NULL")
    if query.canonical_only:
        clauses.append("g.group_id IS NOT NULL AND d.verdict = 'keep'")

    return " WHERE " + " AND ".join(clauses), params


def _build_order(query: FindQuery, kind: str) -> str:
    direction = "ASC" if query.order == "asc" else "DESC"
    if query.sort == "confidence":
        # Unknown confidence sorts last in either direction; NULL is never 0.
        return (
            " ORDER BY (d.confidence IS NULL) ASC, "
            f"d.confidence {direction}, f.file_id ASC"
        )
    windows_column, posix_column = _SORT_COLUMNS[query.sort]
    column = windows_column if kind == platform.PLATFORM_WINDOWS else posix_column
    return f" ORDER BY {column} {direction}, f.file_id ASC"


def _row_payload(row: Any) -> dict[str, Any]:
    abs_path = str(row["abs_path"])
    duplicate_group_id = row["duplicate_group_id"]
    verdict = row["decision_verdict"]
    decision_status = row["decision_status"]
    decision = None
    if verdict is not None or decision_status is not None:
        decision = {
            "verdict": verdict,
            "category": row["decision_category"],
            "confidence": row["decision_confidence"],
            "status": decision_status,
        }
    return {
        "file_id": int(row["file_id"]),
        "path": abs_path,
        "name": str(row["filename"]),
        "extension": str(row["ext"] or ""),
        "size_bytes": int(row["size_bytes"]),
        "mtime_utc": str(row["mtime_utc"]),
        "drive": _drive_of(abs_path),
        "status": str(row["file_status"]),
        "hashes": {
            "partial": row["partial_hash"],
            "full": row["full_hash"],
        },
        "duplicate_group_id": (
            int(duplicate_group_id)
            if duplicate_group_id is not None
            else None
        ),
        "is_duplicate": duplicate_group_id is not None,
        "is_canonical": duplicate_group_id is not None and verdict == "keep",
        "decision": decision,
    }


def inventory_freshness(
    connection: Any,
    *,
    now: datetime | None = None,
    stale_after_days: float = DEFAULT_STALE_AFTER_DAYS,
) -> dict[str, Any]:
    """Return inventory freshness metadata derived from ``scan_runs``.

    State machine: ``no-scan`` (no completed scan run), ``empty`` (completed scan
    with zero active files), ``stale`` (latest completed scan older than
    ``stale_after_days``, with an unparseable timestamp, or implausibly in the
    future beyond clock-skew tolerance), and ``current``.  ``active_file_count``
    and ``active_bytes`` are visible row counts; ``active_physical_file_count``
    and ``active_physical_bytes`` deduplicate shared ``inode_id`` values.
    """

    threshold = _parse_float(
        "stale_after_days",
        stale_after_days,
        minimum=0.0,
        maximum=MAX_AGE_DAYS,
    )
    if threshold is None:
        raise InvalidQueryError("stale_after_days", "must be a number")
    current = _resolve_now(now)

    latest = connection.execute(
        "SELECT run_id, started_at, finished_at, status "
        "FROM scan_runs WHERE status = 'completed' "
        "ORDER BY COALESCE(finished_at, started_at) DESC, run_id DESC LIMIT 1"
    ).fetchone()
    active_row = connection.execute(
        "WITH active AS ("
        "  SELECT file_id, inode_id, size_bytes,"
        "         CASE WHEN inode_id IS NOT NULL AND TRIM(inode_id) <> ''"
        "              THEN 'inode:' || inode_id"
        "              ELSE 'file:' || file_id END AS physical_key"
        "  FROM files WHERE status = 'active'"
        "), physical AS ("
        "  SELECT physical_key, MAX(size_bytes) AS size_bytes"
        "  FROM active GROUP BY physical_key"
        ") "
        "SELECT (SELECT COUNT(*) FROM active) AS count,"
        "       (SELECT COALESCE(SUM(size_bytes), 0) FROM active) AS bytes,"
        "       (SELECT COUNT(*) FROM physical) AS physical_count,"
        "       (SELECT COALESCE(SUM(size_bytes), 0) FROM physical)"
        "           AS physical_bytes"
    ).fetchone()
    active_count = int(active_row["count"] or 0)
    active_bytes = int(active_row["bytes"] or 0)
    active_physical_file_count = int(active_row["physical_count"] or 0)
    active_physical_bytes = int(active_row["physical_bytes"] or 0)

    latest_timestamp: str | None = None
    if latest is None:
        state = "no-scan"
    else:
        latest_timestamp = latest["finished_at"] or latest["started_at"]
        parsed = schema.parse_utc_iso(latest_timestamp)
        if parsed is None:
            state = "stale"
        elif (
            (parsed - current).total_seconds()
            > CLOCK_SKEW_TOLERANCE_SECONDS
        ):
            state = "stale"
        elif active_count == 0:
            state = "empty"
        else:
            age_days = (current - parsed).total_seconds() / 86400.0
            state = "stale" if age_days > threshold else "current"

    return {
        "state": state,
        "is_current": state == "current",
        "is_stale": state == "stale",
        "stale_after_days": threshold,
        "latest_completed_scan": dict(latest) if latest is not None else None,
        "latest_completed_scan_at": latest_timestamp,
        "active_file_count": active_count,
        "active_bytes": active_bytes,
        "active_physical_file_count": active_physical_file_count,
        "active_physical_bytes": active_physical_bytes,
    }


def find_files(
    connection: Any,
    params: Mapping[str, Any] | None = None,
    *,
    now: datetime | None = None,
    stale_after_days: float = DEFAULT_STALE_AFTER_DAYS,
    policy: guardrails.GuardrailPolicy | None = None,
    platform_kind: str | None = None,
) -> dict[str, Any]:
    """Run one bounded, read-only metadata query and include freshness metadata.

    No user file is opened and no SQLite write is issued.  Protected/denied/
    secret paths (including configured policy extras) and ``missing`` files are
    filtered out before pagination, so ``total`` and ``items`` reflect only
    returnable inventory rows.  Credential-shaped strings in the returned
    envelope are redacted without changing its structure.
    """

    query = parse_find_query(params)
    current = _resolve_now(now)
    kind = resolve_platform_kind(connection, platform_kind)
    # Validate freshness threshold before querying so bad input fails cleanly.
    freshness = inventory_freshness(
        connection, now=current, stale_after_days=stale_after_days
    )
    where, sql_params = _build_where(query, now=current)
    sql = _SELECT_SQL + where + _build_order(query, kind)

    offset = (query.page - 1) * query.page_size
    end = offset + query.page_size
    items: list[dict[str, Any]] = []
    total = 0
    cursor = connection.execute(sql, sql_params)
    try:
        for row in cursor:
            if _is_hidden_path(row["abs_path"], policy=policy):
                continue
            if offset <= total < end:
                items.append(_row_payload(row))
            total += 1
    finally:
        cursor.close()

    return redact_payload(
        {
            "query": query.as_filters(),
            "freshness": freshness,
            "items": items,
            "total": total,
            "page": query.page,
            "page_size": query.page_size,
            "total_pages": math.ceil(total / query.page_size) if total else 0,
        }
    )


__all__ = [
    "CLOCK_SKEW_TOLERANCE_SECONDS",
    "DECISION_STATUSES",
    "DEFAULT_ORDER",
    "DEFAULT_PAGE_SIZE",
    "DEFAULT_SORT",
    "DEFAULT_STALE_AFTER_DAYS",
    "FILE_STATUSES",
    "FindQuery",
    "InvalidQueryError",
    "MAX_ABSOLUTE_SIZE",
    "MAX_AGE_DAYS",
    "MAX_PAGE",
    "MAX_PAGE_SIZE",
    "ORDER_KEYS",
    "SORT_KEYS",
    "VERDICT_VALUES",
    "find_files",
    "inventory_freshness",
    "parse_find_query",
    "redact_payload",
    "redact_text",
]
