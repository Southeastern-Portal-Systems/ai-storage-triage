"""The platform one scan run was written under (roadmap §3.5).

Read-only resolver shared by the migration, the readers and the resume check.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any

import triage_platform as platform

__all__ = [
    "PlatformEvidenceError",
    "RunPlatform",
    "classify_path_kind",
    "latest_run_platform",
    "path_evidence",
    "resolve_run_platform",
    "roots_declaration",
]

_KINDS = frozenset({platform.PLATFORM_WINDOWS, platform.PLATFORM_POSIX})


def _other_kind(kind: str) -> str:
    return platform.PLATFORM_POSIX if kind == platform.PLATFORM_WINDOWS else platform.PLATFORM_WINDOWS


class PlatformEvidenceError(platform.PlatformError):
    """A run's platform cannot be resolved without guessing."""


@dataclass(frozen=True)
class RunPlatform:
    """One resolved run kind plus where it came from."""

    kind: str
    source: str  # "column" | "roots_json" | "paths" | "default"
    conflict: bool  # the column disagrees with a lower-precedence source


def classify_path_kind(path: object) -> str | None:
    """The kind one raw path is evidence for, or ``None`` when it is ambiguous."""

    if not isinstance(path, str) or not path:
        return None
    # ``//x`` is a legal POSIX path and a UNC spelling, so it decides nothing.
    if path.startswith("//"):
        return None
    if path.startswith("\\\\"):
        if len(path) > 2 and path[2] not in "\\/":
            return platform.PLATFORM_WINDOWS
        return None
    if path[0] == "/":
        return platform.PLATFORM_POSIX
    if (
        len(path) >= 3
        and path[0] in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        and path[1] == ":"
        and path[2] in "\\/"
    ):
        return platform.PLATFORM_WINDOWS
    return None


def _entries(roots_json: object) -> tuple[Any, ...]:
    """The stored entry dicts, tolerating anything unparseable."""

    if not roots_json:
        return ()
    try:
        payload = json.loads(roots_json)
    except (TypeError, ValueError, RecursionError):
        return ()
    return tuple(payload if isinstance(payload, list) else [payload])


def roots_declaration(roots_json: object, *, tolerant: bool) -> str | None:
    """The platform ``roots_json`` declares, or ``None`` when it declares nothing.

    ``tolerant`` is used when the stored column already decides the run: a
    malformed or unknown ``roots_json`` must then not block the answer.
    """

    if not roots_json:
        return None
    try:
        payload = json.loads(roots_json)
    except (TypeError, ValueError, RecursionError) as error:
        if tolerant:
            return None
        raise PlatformEvidenceError(
            f"scan run roots_json is not valid JSON: {error}"
        ) from error
    declared = [
        str(entry["platform"])
        for entry in (payload if isinstance(payload, list) else [payload])
        if isinstance(entry, dict) and entry.get("platform") is not None
    ]
    invalid = sorted({value for value in declared if value not in _KINDS})
    if invalid or len(set(declared)) > 1:
        if tolerant:
            return None
        detail = invalid or sorted(set(declared))
        raise PlatformEvidenceError(
            f"scan run roots_json declares an unusable platform: {detail}"
        )
    return declared[0] if declared else None


def path_evidence(
    connection: sqlite3.Connection, run_id: int, roots_json: object
) -> frozenset[str]:
    """Every kind the run's root paths and ``files.abs_path`` rows evidence."""
    kinds: set[str] = set()
    for entry in _entries(roots_json):
        if not isinstance(entry, dict):
            continue
        kind = classify_path_kind(entry.get("path"))
        if kind is not None:
            kinds.add(kind)
        if len(kinds) == 2:
            return frozenset(kinds)
    cursor = connection.execute(
        "SELECT abs_path FROM files WHERE scan_run_id = ?", (int(run_id),)
    )
    try:
        for row in cursor:
            kind = classify_path_kind(row[0])
            if kind is not None:
                kinds.add(kind)
            if len(kinds) == 2:
                break
    finally:
        cursor.close()
    return frozenset(kinds)


def _run_record(
    connection: sqlite3.Connection, run_id: object
) -> tuple[int, object, object]:
    """Return ``(run_id, roots_json, platform)``; a missing column reads as NULL."""
    if isinstance(run_id, bool) or not isinstance(run_id, int):
        raise PlatformEvidenceError(f"scan run {run_id!r} is not a run id")
    run = run_id
    columns = {
        str(row[1]) for row in connection.execute("PRAGMA table_info(scan_runs)")
    }
    if not columns:
        raise PlatformEvidenceError("scan run table is missing")
    value = "platform" if "platform" in columns else "NULL"
    row = connection.execute(
        f"SELECT run_id, roots_json, {value} FROM scan_runs WHERE run_id = ?",
        (run,),
    ).fetchone()
    if row is None:
        raise PlatformEvidenceError(f"scan run {run} does not exist")
    return run, row[1], row[2]


def resolve_run_platform(
    connection: sqlite3.Connection,
    run_id: int,
    *,
    default_platform: str = platform.PLATFORM_WINDOWS,
    check_conflict: bool = False,
) -> RunPlatform:
    """Resolve one run: column, then ``roots_json``, then path evidence, then default."""
    if default_platform not in _KINDS:
        raise PlatformEvidenceError(
            f"unsupported default platform: {default_platform!r}"
        )
    run, roots_json, stored = _run_record(connection, run_id)
    if stored is not None:
        if stored not in _KINDS:
            raise PlatformEvidenceError(
                f"scan run {run} records an unsupported platform: {stored!r}"
            )
        other = _other_kind(stored)
        conflict = roots_declaration(roots_json, tolerant=True) not in (
            None,
            stored,
        )
        if check_conflict and other in path_evidence(connection, run, roots_json):
            conflict = True
        return RunPlatform(str(stored), "column", conflict)
    declared = roots_declaration(roots_json, tolerant=False)
    if declared is not None:
        other = _other_kind(declared)
        if other in path_evidence(connection, run, roots_json):
            raise PlatformEvidenceError(
                f"scan run {run} declares {declared!r} but its paths evidence "
                f"{other!r}"
            )
        return RunPlatform(declared, "roots_json", False)
    evidence = path_evidence(connection, run, roots_json)
    if len(evidence) > 1:
        raise PlatformEvidenceError(
            f"scan run {run} mixes path kinds: {sorted(evidence)}"
        )
    if evidence:
        return RunPlatform(next(iter(evidence)), "paths", False)
    return RunPlatform(default_platform, "default", False)


def latest_run_platform(connection: sqlite3.Connection) -> RunPlatform:
    """Resolve the newest scan run, the run every read surface sorts by today."""
    row = connection.execute(
        "SELECT run_id FROM scan_runs "
        "ORDER BY COALESCE(finished_at, started_at) DESC, run_id DESC LIMIT 1"
    ).fetchone()
    if row is None:
        return RunPlatform(platform.PLATFORM_WINDOWS, "default", False)
    return resolve_run_platform(connection, int(row[0]))
