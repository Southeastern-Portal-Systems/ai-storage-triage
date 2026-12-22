"""Secret-safe dossier builder and context bundler (Phase 3).

Phase 3 turns the Phase 1-2 inventory into compact, redacted JSON units that a
future LLM can judge without ever touching the filesystem itself:

* **Folder rollups** collapse whole self-contained directories (``node_modules``,
  ``venv``, ``dist``, ``build``, ...) or stale directory islands into one unit,
  including recursive size/mtime/extension statistics and sibling markers such as
  ``package.json``.
* **Duplicate-group dossiers** describe ambiguous exact-duplicate sets that the
  deterministic rules intentionally left ``unassigned``.
* **File dossiers** cover unresolved files, but only attach a short text snippet
  for an explicit safe-extension allow-list.

Safety contract:

* ``.env`` and other secret-bearing paths are detected with
  :func:`triage_guardrails.is_secret_path` and are **never opened**.  A forged
  database row cannot bypass this check.
* Snippets are read through the builtin binary ``open`` for at most
  :data:`HARD_MAX_SNIPPET_BYTES` (512) bytes, then stripped of control characters
  and redacted with :func:`triage_guardrails.redact_text`.
* Protected paths, reparse points, and cloud placeholders are skipped entirely.
* Dossiers are grouped into batches bounded by item count and estimated tokens.
* Configuration is loaded through :func:`triage_guardrails.load_config`
  (Infisical-first, plaintext-secret rejection).  This module never reads
  ``.env`` files, process environment variables, or live drives.

Tests use synthetic ``.runtime/test-tmp`` trees and in-memory SQLite only.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sqlite3
import stat
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import triage_guardrails as guardrails
from triage_schema import parse_utc_iso

logger = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = REPO_ROOT / "config" / "triage.config.json"

# The roadmap caps snippets at 512 bytes; config may lower but never raise this.
HARD_MAX_SNIPPET_BYTES = 512
HARD_MAX_ITEMS_PER_BATCH = 15
HARD_MAX_TOKENS_PER_BATCH = 4000

DEFAULT_SAFE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".md",
        ".txt",
        ".json",
        ".toml",
        ".yaml",
        ".yml",
        ".py",
        ".js",
        ".bat",
        ".sh",
        ".log",
    }
)

# Directory names whose contents are normally regenerable.  Detection only marks a
# candidate; the semantic LLM verdict still decides keep/quarantine/review.
ARTIFACT_DIRECTORY_NAMES: frozenset[str] = frozenset(
    {
        "__pycache__",
        ".mypy_cache",
        ".next",
        ".nuxt",
        ".pytest_cache",
        ".venv",
        "bower_components",
        "build",
        "coverage",
        "dist",
        "node_modules",
        "out",
        "target",
        "venv",
    }
)

# Names that give a rollup context: is this artifact inside a real project, and is
# the parent an active codebase?  Presence is checked by directory listing only.
SIBLING_MARKER_NAMES: tuple[str, ...] = (
    ".git",
    "Cargo.toml",
    "CMakeLists.txt",
    "Gemfile",
    "Makefile",
    "README.md",
    "README.rst",
    "build.gradle",
    "build.gradle.kts",
    "composer.json",
    "go.mod",
    "package-lock.json",
    "package.json",
    "pnpm-lock.yaml",
    "pom.xml",
    "pyproject.toml",
    "requirements.txt",
    "setup.cfg",
    "setup.py",
    "yarn.lock",
)

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class DossierError(ValueError):
    """Raised when dossier settings violate the safety contract."""


# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class DossierSettings:
    """Safety-relevant subset of ``triage.config.json`` for dossier building."""

    max_snippet_bytes: int = HARD_MAX_SNIPPET_BYTES
    safe_extensions: frozenset[str] = DEFAULT_SAFE_EXTENSIONS
    stale_days: int = 365
    max_items_per_batch: int = HARD_MAX_ITEMS_PER_BATCH
    max_tokens_per_batch: int = HARD_MAX_TOKENS_PER_BATCH
    max_snippets_per_folder: int = 2
    max_group_copies: int = 10
    max_top_extensions: int = 8
    policy: guardrails.GuardrailPolicy | None = None


def _positive_int(value: Any, name: str, *, maximum: int | None = None) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise DossierError(f"{name} must be an integer") from exc
    if parsed <= 0:
        raise DossierError(f"{name} must be positive")
    if maximum is not None:
        parsed = min(parsed, maximum)
    return parsed


def _parse_safe_extensions(value: Any) -> frozenset[str]:
    if value is None:
        return DEFAULT_SAFE_EXTENSIONS
    if not isinstance(value, list):
        raise DossierError("dossier.safe_extensions must be a JSON array")
    parsed: set[str] = set()
    for raw in value:
        if not isinstance(raw, str):
            raise DossierError("dossier.safe_extensions entries must be strings")
        ext = raw.strip().casefold()
        if not ext:
            continue
        if not ext.startswith("."):
            ext = "." + ext
        if ext.startswith(".env") or ext in {".pem", ".key", ".pfx", ".p12", ".der"}:
            raise DossierError("dossier.safe_extensions cannot contain secret-bearing types")
        parsed.add(ext)
    # A missing or empty allow-list would silently disable snippets; keep the
    # built-in safe list instead of making the feature look broken.
    return frozenset(parsed) if parsed else DEFAULT_SAFE_EXTENSIONS


def settings_from_config(config: Mapping[str, Any]) -> DossierSettings:
    """Build :class:`DossierSettings` from an already validated config mapping."""

    dossier = config.get("dossier", {})
    if not isinstance(dossier, Mapping):
        raise DossierError("dossier section must be a JSON object")
    scan = config.get("scan", {})
    if not isinstance(scan, Mapping):
        raise DossierError("scan section must be a JSON object")

    try:
        stale_days = int(scan.get("stale_days", 365))
    except (TypeError, ValueError) as exc:
        raise DossierError("scan.stale_days must be a non-negative integer") from exc
    if stale_days < 0:
        raise DossierError("scan.stale_days must be a non-negative integer")

    return DossierSettings(
        max_snippet_bytes=_positive_int(
            dossier.get("max_snippet_bytes", HARD_MAX_SNIPPET_BYTES),
            "dossier.max_snippet_bytes",
            maximum=HARD_MAX_SNIPPET_BYTES,
        ),
        safe_extensions=_parse_safe_extensions(dossier.get("safe_extensions")),
        stale_days=stale_days,
        max_items_per_batch=_positive_int(
            dossier.get("max_items_per_batch", HARD_MAX_ITEMS_PER_BATCH),
            "dossier.max_items_per_batch",
            maximum=HARD_MAX_ITEMS_PER_BATCH,
        ),
        max_tokens_per_batch=_positive_int(
            dossier.get("max_tokens_per_batch", HARD_MAX_TOKENS_PER_BATCH),
            "dossier.max_tokens_per_batch",
            maximum=HARD_MAX_TOKENS_PER_BATCH,
        ),
        max_snippets_per_folder=_positive_int(
            dossier.get("max_snippets_per_folder", 2),
            "dossier.max_snippets_per_folder",
            maximum=5,
        ),
        max_group_copies=_positive_int(
            dossier.get("max_group_copies", 10),
            "dossier.max_group_copies",
            maximum=25,
        ),
        max_top_extensions=_positive_int(
            dossier.get("max_top_extensions", 8),
            "dossier.max_top_extensions",
            maximum=16,
        ),
        policy=guardrails.policy_from_config(config),
    )


def load_dossier_settings(
    config_path: str | os.PathLike[str] | None = None,
) -> DossierSettings:
    """Load dossier settings through the guardrail config validator."""

    config = guardrails.load_config(config_path or DEFAULT_CONFIG_PATH)
    return settings_from_config(config)


# --------------------------------------------------------------------------- #
# Text safety and snippet extraction
# --------------------------------------------------------------------------- #


def clean_text(text: str) -> str:
    """Remove control characters while keeping newlines and tabs."""

    if not isinstance(text, str):
        return ""
    return _CONTROL_CHARS.sub("", text)


def _redact(text: str, redactor: guardrails.SecretRedactor | None) -> str:
    if redactor is not None:
        return redactor.redact(text)
    return guardrails.redact_text(text)


def is_safe_snippet_file(
    path: str | os.PathLike[str],
    settings: DossierSettings | None = None,
) -> tuple[bool, str]:
    """Return ``(allowed, reason)`` for reading a text snippet from ``path``.

    Secret-bearing paths are rejected *before* any extension or filesystem check,
    so ``.env``, ``.env.local``, keys, and credential stores are never opened.
    """

    settings = settings or DossierSettings()
    raw = os.fspath(path)
    if not raw:
        return False, "empty path"

    name = os.path.basename(os.path.normpath(raw))
    policy = settings.policy
    extra_patterns = policy.extra_secret_patterns if policy is not None else None
    if guardrails.is_secret_path(raw, extra_patterns=extra_patterns) or name.casefold().startswith(".env"):
        return False, "secret-bearing path"

    ext = os.path.splitext(name)[1].casefold()
    if ext not in settings.safe_extensions:
        return False, "extension not in safe text allow-list"

    result = guardrails.check_guarded_path(
        raw, policy=policy, allow_missing=False
    )
    if not result.safe:
        return False, result.reason
    if result.info is None or not stat.S_ISREG(result.info.st_mode):
        return False, "not a regular file"
    return True, ""


def _row_guardrail_safe(path: str | os.PathLike[str], settings: DossierSettings) -> bool:
    """Validate an inventory row path through the shared ancestor gate."""

    result = guardrails.check_guarded_path(
        path, policy=settings.policy, allow_missing=True
    )
    return result.safe


@dataclass(frozen=True)
class TextSnippet:
    """A bounded, control-stripped, redacted head snippet."""

    text: str
    bytes_read: int
    truncated: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "bytes_read": self.bytes_read,
            "truncated": self.truncated,
        }


def extract_text_snippet(
    path: str | os.PathLike[str],
    *,
    settings: DossierSettings | None = None,
    redactor: guardrails.SecretRedactor | None = None,
) -> TextSnippet | None:
    """Read at most 512 bytes of a safe text file and redact it.

    Returns ``None`` without opening the file when the path is secret-bearing,
    protected, a reparse point, a cloud placeholder, non-text, or unreadable.
    """

    settings = settings or DossierSettings()
    safe, reason = is_safe_snippet_file(path, settings)
    if not safe:
        logger.debug("snippet skipped (%s)", reason)
        return None

    limit = min(settings.max_snippet_bytes, HARD_MAX_SNIPPET_BYTES)
    try:
        with guardrails.open_guarded_file(
            path, policy=settings.policy
        ) as (handle, info):
            truncated = int(info.st_size) > limit
            raw = handle.read(limit)
    except (OSError, guardrails.GuardrailBlocked):
        logger.debug("snippet skipped (read error)")
        return None

    text = raw.decode("utf-8", errors="replace")
    return TextSnippet(
        text=_redact(clean_text(text), redactor),
        bytes_read=len(raw),
        truncated=truncated,
    )


def estimate_tokens(value: str | Mapping[str, Any] | Sequence[Any]) -> int:
    """Cheap conservative token estimate (about four characters per token)."""

    if isinstance(value, str):
        text = value
    else:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return max(1, (len(text) + 3) // 4)


def estimate_dossier_tokens(dossier: Mapping[str, Any]) -> int:
    return estimate_tokens(dossier)


_LOW_SIGNAL_DOSSIER_FIELDS = frozenset({"drive_serial"})


def _compact_mapping(mapping: Mapping[str, Any]) -> dict[str, Any]:
    compacted: dict[str, Any] = {}
    for key, value in mapping.items():
        if key in _LOW_SIGNAL_DOSSIER_FIELDS:
            continue
        if value is None or (isinstance(value, str) and value == ""):
            continue
        if isinstance(value, Mapping):
            nested = _compact_mapping(value)
            if nested:
                compacted[key] = nested
        elif isinstance(value, list):
            entries: list[Any] = []
            for entry in value:
                if isinstance(entry, Mapping):
                    entry = _compact_mapping(entry)
                if entry is None or (isinstance(entry, str) and entry == ""):
                    continue
                if isinstance(entry, (Mapping, list)) and not entry:
                    continue
                entries.append(entry)
            if entries:
                compacted[key] = entries
        else:
            compacted[key] = value
    return compacted


def compact_dossier(dossier: Mapping[str, Any]) -> dict[str, Any]:
    """Return a prompt-compacted deep copy of one dossier.

    ``None``, empty strings/lists/maps, and low-signal machine identifiers are
    omitted so the LLM sees the same evidence with fewer tokens.
    """

    return _compact_mapping(dossier)


def compact_batch_dossiers(
    dossiers: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, Any], ...]:
    """Compact dossiers and replace duplicate snippet text with a reference.

    The first occurrence of a snippet within the batch keeps the full redacted
    text; later identical snippets point at that dossier's ``target_id`` via
    ``duplicate_of`` so evidence is not duplicated or lost.
    """

    seen_snippets: dict[str, str] = {}
    compacted: list[dict[str, Any]] = []
    for raw in dossiers:
        item = compact_dossier(raw)
        target_id = str(item.get("target_id", ""))
        snippet = item.get("snippet")
        if isinstance(snippet, Mapping) and isinstance(snippet.get("text"), str):
            text = snippet["text"]
            if text in seen_snippets:
                replacement = {
                    key: value for key, value in snippet.items() if key != "text"
                }
                replacement["duplicate_of"] = seen_snippets[text]
                item["snippet"] = replacement
            else:
                seen_snippets[text] = target_id
        snippets = item.get("snippets")
        if isinstance(snippets, list):
            replaced: list[Any] = []
            for entry in snippets:
                if isinstance(entry, Mapping) and isinstance(entry.get("text"), str):
                    text = entry["text"]
                    if text in seen_snippets:
                        replacement = {
                            key: value
                            for key, value in entry.items()
                            if key != "text"
                        }
                        replacement["duplicate_of"] = seen_snippets[text]
                        replaced.append(replacement)
                    else:
                        seen_snippets[text] = target_id
                        replaced.append(dict(entry))
                else:
                    replaced.append(entry)
            item["snippets"] = replaced
        compacted.append(item)
    return tuple(compacted)


# --------------------------------------------------------------------------- #
# Folder rollups
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class FolderRollup:
    """A detected artifact or stale directory with pre-computed context."""

    path: str
    reason: str
    total_files: int
    total_paths: int
    total_bytes: int
    newest_mtime_utc: str | None
    oldest_mtime_utc: str | None
    top_extensions: tuple[tuple[str, int], ...]
    sibling_markers: tuple[str, ...]
    local_markers: tuple[str, ...]
    snippet_candidates: tuple[str, ...]


@dataclass
class _DirNode:
    path: str


def _basename(path: str) -> str:
    return os.path.basename(os.path.normpath(path))


def _depth(norm_path: str) -> int:
    _drive, tail = os.path.splitdrive(norm_path)
    return len([part for part in re.split(r"[\\/]+", tail) if part])


def _is_drive_root(norm_path: str) -> bool:
    return os.path.dirname(norm_path) == norm_path


def _ancestors(norm_path: str) -> Iterable[str]:
    current = os.path.dirname(norm_path)
    while current and current != norm_path:
        yield current
        parent = os.path.dirname(current)
        if parent == current:
            return
        current = parent


def _concat_iso(earlier: str | None, later: str | None) -> str | None:
    """Return the earlier of two stored UTC timestamps."""

    first = parse_utc_iso(earlier)
    second = parse_utc_iso(later)
    if first is None:
        return later
    if second is None:
        return earlier
    return earlier if first <= second else later


def _latest_iso(first: str | None, second: str | None) -> str | None:
    left = parse_utc_iso(first)
    right = parse_utc_iso(second)
    if left is None:
        return second
    if right is None:
        return first
    return first if left >= right else second


def _physical_key(row: sqlite3.Row) -> str:
    return str(row["inode_id"] or f"path:{os.path.normcase(row['abs_path'])}")


def _markers_in(directory: str, settings: DossierSettings) -> tuple[str, ...]:
    """Return canonical marker names present in ``directory`` (listing only)."""

    if not _row_guardrail_safe(directory, settings):
        return ()
    canonical = {name.casefold(): name for name in SIBLING_MARKER_NAMES}
    found: set[str] = set()
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                match = canonical.get(entry.name.casefold())
                if match is not None:
                    found.add(match)
    except OSError:
        return ()
    return tuple(sorted(found, key=str.casefold))


def _make_rollup(
    path: str,
    reason: str,
    rows: Sequence[sqlite3.Row],
    *,
    settings: DossierSettings,
) -> FolderRollup:
    physical: dict[str, sqlite3.Row] = {}
    extensions: Counter[str] = Counter()
    newest: str | None = None
    oldest: str | None = None
    for row in rows:
        extensions[str(row["ext"] or "(none)").casefold()] += 1
        newest = _latest_iso(newest, row["mtime_utc"])
        oldest = _concat_iso(oldest, row["mtime_utc"])
        physical.setdefault(_physical_key(row), row)

    total_bytes = sum(int(row["size_bytes"]) for row in physical.values())
    top = tuple(
        sorted(extensions.items(), key=lambda item: (-item[1], item[0]))[
            : settings.max_top_extensions
        ]
    )

    parent = os.path.dirname(os.path.normpath(path))
    candidates: list[str] = []
    for row in sorted(rows, key=lambda item: (str(item["filename"]).casefold(), str(item["abs_path"]))):
        candidate = str(row["abs_path"])
        if is_safe_snippet_file(candidate, settings)[0]:
            candidates.append(candidate)
        if len(candidates) >= settings.max_snippets_per_folder * 3:
            break

    return FolderRollup(
        path=os.path.normpath(path),
        reason=reason,
        total_files=len(physical),
        total_paths=len(rows),
        total_bytes=total_bytes,
        newest_mtime_utc=newest,
        oldest_mtime_utc=oldest,
        top_extensions=top,
        sibling_markers=(
            _markers_in(parent, settings) if parent and parent != path else ()
        ),
        local_markers=_markers_in(path, settings),
        snippet_candidates=tuple(candidates),
    )


def collect_folder_rollups(
    connection: sqlite3.Connection,
    *,
    settings: DossierSettings | None = None,
    now: datetime | None = None,
) -> tuple[FolderRollup, ...]:
    """Detect artifact folders and stale directory islands from inventory rows.

    Only rows already present in the SQLite inventory are considered; this function
    never walks a live drive.  Protected rows, reparse rows, and non-active rows are
    ignored even if a forged row exists.
    """

    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    settings = settings or DossierSettings()
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    current = current.astimezone(timezone.utc)

    raw_rows = connection.execute(
        "SELECT file_id, abs_path, rel_path, parent_dir, filename, ext, size_bytes, "
        "mtime_utc, inode_id, is_reparse FROM files WHERE status = 'active' "
        "ORDER BY abs_path"
    ).fetchall()

    rows: list[sqlite3.Row] = []
    for row in raw_rows:
        if int(row["is_reparse"] or 0):
            continue
        if not _row_guardrail_safe(row["abs_path"], settings):
            continue
        rows.append(row)
    if not rows:
        return ()

    nodes: dict[str, _DirNode] = {}
    children: dict[str, set[str]] = defaultdict(set)

    def ensure_path(original: str) -> str:
        display = os.path.normpath(os.path.abspath(original))
        chain: list[tuple[str, str]] = []
        cursor = display
        while True:
            norm = guardrails.normalize_path(cursor)
            chain.append((norm, cursor))
            if norm in nodes:
                break
            parent = os.path.dirname(cursor)
            if parent == cursor:
                break
            cursor = parent
        for norm, shown in reversed(chain):
            if norm in nodes:
                continue
            nodes[norm] = _DirNode(path=shown)
            parent_display = os.path.dirname(shown)
            if parent_display and parent_display != shown:
                parent_norm = guardrails.normalize_path(parent_display)
                children[parent_norm].add(norm)
        return guardrails.normalize_path(display)

    own_rows: dict[str, list[sqlite3.Row]] = defaultdict(list)
    artifact_rows: dict[str, list[sqlite3.Row]] = defaultdict(list)

    parent_norms: dict[int, str] = {}
    for row in rows:
        parent_norm = ensure_path(str(row["parent_dir"]))
        parent_norms[int(row["file_id"])] = parent_norm

    # A rollup root may be an ancestor that contains no direct inventory rows (all
    # 500 files may live in ``node_modules/left-pad``), so scan every known node.
    artifact_dirs: set[str] = {
        norm
        for norm, node in nodes.items()
        if _basename(node.path).casefold() in ARTIFACT_DIRECTORY_NAMES
    }

    # An artifact directory nested inside another artifact is subsumed by the outer
    # boundary (``build/node_modules`` rolls up at ``build``).
    artifact_roots: list[str] = [
        node
        for node in sorted(artifact_dirs, key=_depth)
        if not any(ancestor in artifact_dirs for ancestor in _ancestors(node))
    ]
    artifact_root_set = set(artifact_roots)

    def artifact_root_for(norm_path: str) -> str | None:
        current = norm_path
        while True:
            if current in artifact_root_set:
                return current
            parent = os.path.dirname(current)
            if parent == current:
                return None
            current = parent

    for row in rows:
        parent_norm = parent_norms[int(row["file_id"])]
        root = artifact_root_for(parent_norm)
        if root is None:
            own_rows[parent_norm].append(row)
        else:
            artifact_rows[root].append(row)

    # Recursive newest/oldest/count for stale-island detection.  Artifact rows are
    # excluded so a regenerable checkout cannot make a project look active.
    recursive_count: dict[str, int] = {norm: 0 for norm in nodes}
    recursive_newest: dict[str, str | None] = {norm: None for norm in nodes}
    recursive_oldest: dict[str, str | None] = {norm: None for norm in nodes}
    for norm in sorted(nodes, key=_depth, reverse=True):
        count = len(own_rows.get(norm, ()))
        newest: str | None = None
        oldest: str | None = None
        for row in own_rows.get(norm, ()):
            newest = _latest_iso(newest, row["mtime_utc"])
            oldest = _concat_iso(oldest, row["mtime_utc"])
        for child in children.get(norm, ()):
            count += recursive_count.get(child, 0)
            newest = _latest_iso(newest, recursive_newest.get(child))
            oldest = _concat_iso(oldest, recursive_oldest.get(child))
        recursive_count[norm] = count
        recursive_newest[norm] = newest
        recursive_oldest[norm] = oldest

    threshold = current - timedelta(days=settings.stale_days)
    stale_dirs: set[str] = set()
    for norm in nodes:
        if _is_drive_root(norm) or recursive_count.get(norm, 0) <= 0:
            continue
        if norm in artifact_dirs or any(
            ancestor in artifact_dirs for ancestor in _ancestors(norm)
        ):
            continue
        newest = parse_utc_iso(recursive_newest.get(norm))
        if newest is not None and newest < threshold:
            stale_dirs.add(norm)

    # Report only the root of each stale island; the parent may still be recent.
    stale_roots = [
        norm
        for norm in stale_dirs
        if not (
            os.path.dirname(norm) in stale_dirs
            and not _is_drive_root(os.path.dirname(norm))
        )
    ]

    rollups: list[FolderRollup] = []
    for root in sorted(artifact_roots, key=lambda item: os.path.normcase(nodes[item].path)):
        selected = artifact_rows.get(root, [])
        if selected:
            rollups.append(
                _make_rollup(
                    nodes[root].path,
                    "artifact_directory",
                    selected,
                    settings=settings,
                )
            )

    for root in sorted(stale_roots, key=lambda item: os.path.normcase(nodes[item].path)):
        selected = list(own_rows.get(root, ()))
        stack = list(children.get(root, ()))
        while stack:
            child = stack.pop()
            selected.extend(own_rows.get(child, ()))
            stack.extend(children.get(child, ()))
        if selected:
            rollups.append(
                _make_rollup(
                    nodes[root].path,
                    "stale_directory",
                    selected,
                    settings=settings,
                )
            )
    return tuple(rollups)


# --------------------------------------------------------------------------- #
# Dossier construction
# --------------------------------------------------------------------------- #


def _target_hash(prefix: str, value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()
    return f"{prefix}:{digest[:16]}"


def folder_target_id(path: str) -> str:
    """Return the deterministic dossier target id for a folder path."""

    return _target_hash("folder", os.path.normcase(os.path.normpath(path)))


def _display_path(path: str, redactor: guardrails.SecretRedactor | None) -> str:
    return _redact(clean_text(path), redactor)


def build_folder_dossier(
    rollup: FolderRollup,
    *,
    settings: DossierSettings | None = None,
    redactor: guardrails.SecretRedactor | None = None,
) -> dict[str, Any]:
    """Serialize one :class:`FolderRollup` into a compact dossier dict."""

    settings = settings or DossierSettings()
    snippets: list[dict[str, Any]] = []
    for candidate in rollup.snippet_candidates:
        if len(snippets) >= settings.max_snippets_per_folder:
            break
        snippet = extract_text_snippet(candidate, settings=settings, redactor=redactor)
        if snippet is None:
            continue
        snippets.append(
            {
                "name": _display_path(os.path.basename(candidate), redactor),
                **snippet.as_dict(),
            }
        )

    return {
        "target_id": folder_target_id(rollup.path),
        "target_type": "folder",
        "path": _display_path(rollup.path, redactor),
        "name": _display_path(_basename(rollup.path), redactor),
        "rollup_reason": rollup.reason,
        "stats": {
            "total_files": rollup.total_files,
            "total_paths": rollup.total_paths,
            "total_bytes": rollup.total_bytes,
            "newest_mtime_utc": rollup.newest_mtime_utc,
            "oldest_mtime_utc": rollup.oldest_mtime_utc,
        },
        "top_extensions": [
            {"extension": extension, "file_count": count}
            for extension, count in rollup.top_extensions
        ],
        "sibling_markers": list(rollup.sibling_markers),
        "local_markers": list(rollup.local_markers),
        "snippets": snippets,
    }


def _unresolved_rows(connection: sqlite3.Connection) -> list[sqlite3.Row]:
    return connection.execute(
        "SELECT f.*, d.decision_id, d.verdict, d.confidence, d.category, "
        "d.group_id, d.decision_source, d.status AS decision_status "
        "FROM files f LEFT JOIN triage_decisions d ON d.file_id = f.file_id "
        "WHERE f.status = 'active' AND f.is_reparse = 0 "
        "AND (d.decision_id IS NULL "
        "     OR (d.verdict IN ('unassigned', 'review') AND d.status = 'pending')) "
        "ORDER BY f.abs_path"
    ).fetchall()


def build_file_dossier(
    row: sqlite3.Row,
    *,
    settings: DossierSettings | None = None,
    redactor: guardrails.SecretRedactor | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Serialize one unresolved file row, attaching a safe snippet when allowed."""

    settings = settings or DossierSettings()
    abs_path = str(row["abs_path"])
    safe, skip_reason = is_safe_snippet_file(abs_path, settings)
    snippet_dict: dict[str, Any] | None = None
    if safe:
        snippet = extract_text_snippet(abs_path, settings=settings, redactor=redactor)
        if snippet is not None:
            snippet_dict = snippet.as_dict()
        else:
            skip_reason = "snippet unreadable"
    else:
        snippet_dict = None

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    age_days: float | None = None
    parsed_mtime = parse_utc_iso(row["mtime_utc"])
    if parsed_mtime is not None:
        age_days = round((current - parsed_mtime).total_seconds() / 86400.0, 1)

    display_path = _display_path(str(row["rel_path"] or abs_path), redactor)
    return {
        "target_id": f"file:{int(row['file_id'])}",
        "target_type": "file",
        "path": display_path,
        "name": _display_path(str(row["filename"]), redactor),
        "extension": str(row["ext"] or "").casefold(),
        "size_bytes": int(row["size_bytes"]),
        "mtime_utc": row["mtime_utc"],
        "age_days": age_days,
        "drive_label": _display_path(str(row["drive_label"]), redactor) if row["drive_label"] else None,
        "drive_serial": str(row["drive_serial"]) if row["drive_serial"] else None,
        "verdict": row["verdict"],
        "confidence": float(row["confidence"]) if row["confidence"] is not None else None,
        "decision_source": row["decision_source"],
        "duplicate_group_id": int(row["group_id"]) if row["group_id"] is not None else None,
        "snippet": snippet_dict,
        "snippet_skipped": None if snippet_dict else skip_reason,
    }


def build_duplicate_group_dossiers(
    connection: sqlite3.Connection,
    *,
    settings: DossierSettings | None = None,
    redactor: guardrails.SecretRedactor | None = None,
) -> tuple[dict[str, Any], ...]:
    """Build dossiers for ambiguous exact-duplicate groups left for the LLM."""

    settings = settings or DossierSettings()
    groups = connection.execute(
        "SELECT g.group_id, g.full_hash, g.size_bytes, g.file_count, "
        "g.reclaimable_bytes "
        "FROM duplicate_groups g "
        "WHERE EXISTS ("
        "  SELECT 1 FROM triage_decisions d "
        "  WHERE d.group_id = g.group_id "
        "    AND d.verdict IN ('unassigned', 'review') "
        "    AND d.status = 'pending'"
        ") ORDER BY g.group_id"
    ).fetchall()

    dossiers: list[dict[str, Any]] = []
    for group in groups:
        copies = [
            copy
            for copy in connection.execute(
                "SELECT f.file_id, f.abs_path, f.rel_path, f.filename, f.size_bytes, "
                "f.mtime_utc, f.drive_label, f.drive_serial, f.is_reparse "
                "FROM files f JOIN triage_decisions d ON d.file_id = f.file_id "
                "WHERE d.group_id = ? AND f.status = 'active' "
                "ORDER BY f.abs_path LIMIT ?",
                (int(group["group_id"]), settings.max_group_copies),
            ).fetchall()
            if int(copy["is_reparse"] or 0) == 0
            and _row_guardrail_safe(copy["abs_path"], settings)
        ]
        if not copies:
            continue
        dossiers.append(
            {
                "target_id": f"group:{int(group['group_id'])}",
                "target_type": "duplicate_group",
                "full_hash_prefix": str(group["full_hash"])[:16],
                "size_bytes": int(group["size_bytes"]),
                "file_count": int(group["file_count"]),
                "reclaimable_bytes": int(group["reclaimable_bytes"]),
                "copies": [
                    {
                        "path": _display_path(str(copy["rel_path"] or copy["abs_path"]), redactor),
                        "filename": _display_path(str(copy["filename"]), redactor),
                        "size_bytes": int(copy["size_bytes"]),
                        "mtime_utc": copy["mtime_utc"],
                        "drive_label": _display_path(str(copy["drive_label"]), redactor)
                        if copy["drive_label"]
                        else None,
                    }
                    for copy in copies
                ],
            }
        )
    return tuple(dossiers)


def _rollup_file_ids(
    rollups: Sequence[FolderRollup],
    connection: sqlite3.Connection,
) -> set[int]:
    """Map rolled-up absolute paths back to file ids for deduplication."""

    if not rollups:
        return set()
    prefixes = [
        guardrails.normalize_path(rollup.path).rstrip("\\/") + os.sep
        for rollup in rollups
    ]
    ids: set[int] = set()
    for row in connection.execute(
        "SELECT file_id, abs_path FROM files WHERE status = 'active'"
    ).fetchall():
        normalized = guardrails.normalize_path(row["abs_path"])
        if any(normalized.startswith(prefix) for prefix in prefixes):
            ids.add(int(row["file_id"]))
    return ids


def _group_file_ids(connection: sqlite3.Connection) -> set[int]:
    rows = connection.execute(
        "SELECT d.file_id FROM triage_decisions d "
        "JOIN duplicate_groups g ON g.group_id = d.group_id "
        "WHERE d.verdict IN ('unassigned', 'review') AND d.status = 'pending'"
    ).fetchall()
    return {int(row["file_id"]) for row in rows}


def folder_target_members(
    connection: sqlite3.Connection,
    *,
    settings: DossierSettings | None = None,
    now: datetime | None = None,
) -> dict[str, tuple[int, ...]]:
    """Map each folder-dossier target id to its active member file ids.

    A file is attributed only to the **most specific** enclosing rollup, so a
    ``node_modules`` tree nested under a stale project island is never counted in
    both units.  The inventory is read only; no live directory is walked.
    """

    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    settings = settings or DossierSettings()
    rollups = collect_folder_rollups(connection, settings=settings, now=now)
    if not rollups:
        return {}

    ordered = sorted(
        (
            (
                folder_target_id(rollup.path),
                guardrails.normalize_path(rollup.path).rstrip("\\/") + os.sep,
                _depth(guardrails.normalize_path(rollup.path)),
            )
            for rollup in rollups
        ),
        key=lambda item: item[2],
        reverse=True,
    )
    members: dict[str, list[int]] = {
        target_id: [] for target_id, _prefix, _level in ordered
    }
    for row in connection.execute(
        "SELECT file_id, abs_path, is_reparse FROM files WHERE status = 'active'"
    ).fetchall():
        if int(row["is_reparse"] or 0):
            continue
        if not _row_guardrail_safe(row["abs_path"], settings):
            continue
        normalized = guardrails.normalize_path(row["abs_path"])
        for target_id, prefix, _level in ordered:
            if normalized.startswith(prefix):
                members[target_id].append(int(row["file_id"]))
                break
    return {
        target_id: tuple(sorted(file_ids))
        for target_id, file_ids in members.items()
        if file_ids
    }


def build_dossiers(
    connection: sqlite3.Connection,
    *,
    settings: DossierSettings | None = None,
    redactor: guardrails.SecretRedactor | None = None,
    now: datetime | None = None,
) -> tuple[dict[str, Any], ...]:
    """Build every unresolved dossier in deterministic order.

    A file appears exactly once: either inside a folder rollup, inside an ambiguous
    duplicate-group dossier, or as its own file dossier.
    """

    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row
    settings = settings or DossierSettings()
    current = now or datetime.now(timezone.utc)

    unresolved_rows = _unresolved_rows(connection)
    unresolved_paths = {
        guardrails.normalize_path(str(row["abs_path"]))
        for row in unresolved_rows
        if _row_guardrail_safe(row["abs_path"], settings)
    }
    rollups = collect_folder_rollups(connection, settings=settings, now=current)
    # Deterministic rules and operator decisions already resolved concrete files;
    # do not spend LLM tokens on a folder dossier whose members all have decisions.
    rollups = tuple(
        rollup
        for rollup in rollups
        if any(
            path.startswith(
                guardrails.normalize_path(rollup.path).rstrip("\\/") + os.sep
            )
            for path in unresolved_paths
        )
    )
    rollup_ids = _rollup_file_ids(rollups, connection)
    group_ids = _group_file_ids(connection)

    dossiers: list[dict[str, Any]] = [
        build_folder_dossier(rollup, settings=settings, redactor=redactor)
        for rollup in rollups
    ]
    dossiers.extend(
        build_duplicate_group_dossiers(connection, settings=settings, redactor=redactor)
    )

    for row in unresolved_rows:
        file_id = int(row["file_id"])
        if file_id in rollup_ids or file_id in group_ids:
            continue
        if not _row_guardrail_safe(row["abs_path"], settings):
            continue
        dossiers.append(
            build_file_dossier(
                row, settings=settings, redactor=redactor, now=current
            )
        )
    return tuple(dossiers)


# --------------------------------------------------------------------------- #
# Batching
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class DossierBatch:
    """A token/item-bounded group of dossiers for one LLM call."""

    index: int
    dossiers: tuple[dict[str, Any], ...]
    estimated_tokens: int
    oversized: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "batch_index": self.index,
            "estimated_tokens": self.estimated_tokens,
            "oversized": self.oversized,
            "dossiers": list(self.dossiers),
        }


def plan_batches(
    dossiers: Sequence[Mapping[str, Any]],
    *,
    settings: DossierSettings | None = None,
) -> tuple[DossierBatch, ...]:
    """Pack dossiers into batches bounded by item count and estimated tokens.

    A single dossier larger than the token budget is placed alone in its own batch
    and flagged ``oversized`` rather than being split or dropped.
    """

    settings = settings or DossierSettings()
    max_items = min(settings.max_items_per_batch, HARD_MAX_ITEMS_PER_BATCH)
    max_tokens = min(settings.max_tokens_per_batch, HARD_MAX_TOKENS_PER_BATCH)

    batches: list[DossierBatch] = []
    current: list[dict[str, Any]] = []
    current_tokens = 0

    def batch_tokens(items: Sequence[Mapping[str, Any]]) -> int:
        return sum(estimate_dossier_tokens(item) for item in items)

    def flush() -> None:
        nonlocal current, current_tokens
        if not current:
            return
        compacted = compact_batch_dossiers(current)
        tokens = batch_tokens(compacted)
        batches.append(
            DossierBatch(
                index=len(batches),
                dossiers=compacted,
                estimated_tokens=tokens,
                oversized=tokens > max_tokens,
            )
        )
        current = []
        current_tokens = 0

    for dossier in dossiers:
        item = compact_batch_dossiers((dossier,))[0]
        if current:
            candidate = compact_batch_dossiers((*current, item))
            candidate_tokens = batch_tokens(candidate)
            if (
                len(current) >= max_items
                or candidate_tokens > max_tokens
            ):
                flush()
        current.append(item)
        current_tokens = batch_tokens(compact_batch_dossiers(current))
        if len(current) >= max_items or current_tokens >= max_tokens:
            flush()
    flush()
    return tuple(batches)


def build_batches(
    connection: sqlite3.Connection,
    *,
    settings: DossierSettings | None = None,
    redactor: guardrails.SecretRedactor | None = None,
    now: datetime | None = None,
) -> tuple[DossierBatch, ...]:
    """Convenience wrapper: build dossiers and immediately plan bounded batches."""

    settings = settings or DossierSettings()
    return plan_batches(
        build_dossiers(
            connection, settings=settings, redactor=redactor, now=now
        ),
        settings=settings,
    )


def batches_to_json(batches: Sequence[DossierBatch]) -> str:
    """Serialize batches deterministically for storage, logs, or a future LLM call."""

    return json.dumps(
        [batch.as_dict() for batch in batches],
        ensure_ascii=False,
        sort_keys=True,
        indent=2,
    )
