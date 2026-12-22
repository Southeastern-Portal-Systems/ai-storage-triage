"""Deterministic multi-stage duplicate detection (Phase 2).

The grouper spends work only where it can pay off:

1. **Size grouping** — only active, non-zero files whose ``size_bytes`` is shared by
   at least two *distinct physical files* become candidates.  Unique-size files are
   never opened.
2. **Partial SHA-256** — candidates are fingerprinted over the first, middle, and
   last 64 KiB.  Overlapping ranges are merged so no byte is hashed twice.
3. **Full streaming SHA-256** — only files whose partial fingerprint collides are
   read end-to-end.

Exact matches are materialized into ``duplicate_groups``.  Hardlinked paths share
``inode_id`` and are treated as one physical copy, so their bytes are never counted
as reclaimable space.

The module is read-only with respect to the filesystem: it opens files for reading,
never writes, renames, or deletes them.  Configuration is loaded through
:func:`triage_guardrails.load_config`; no ``.env`` file or process environment is
read.  Tests must use synthetic directories only.
"""

from __future__ import annotations

import hashlib
import logging
import os
import sqlite3
import stat
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import triage_guardrails as guardrails
from triage_schema import connect_database, to_utc_iso, utc_now_iso

logger = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = REPO_ROOT / "config" / "triage.config.json"

PARTIAL_CHUNK_BYTES = 64 * 1024
FULL_CHUNK_BYTES = 1024 * 1024

_HASH_COLUMNS = frozenset({"partial_hash", "full_hash"})


# --------------------------------------------------------------------------- #
# Configuration (Infisical-first; never reads .env or the process environment)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class DedupeSettings:
    """Dedupe-relevant subset of ``triage.config.json``."""

    partial_chunk_bytes: int = PARTIAL_CHUNK_BYTES
    full_chunk_bytes: int = FULL_CHUNK_BYTES
    policy: guardrails.GuardrailPolicy | None = None


def _positive_int(value: Any, name: str, default: int) -> int:
    if value is None:
        return default
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a positive integer") from exc
    if parsed <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return parsed


def settings_from_config(config: Mapping[str, Any]) -> DedupeSettings:
    """Build :class:`DedupeSettings` from an already validated config mapping."""

    dedupe = config.get("dedupe", {})
    if not isinstance(dedupe, Mapping):
        raise ValueError("dedupe section must be a JSON object")
    return DedupeSettings(
        partial_chunk_bytes=_positive_int(
            dedupe.get("partial_chunk_bytes"), "dedupe.partial_chunk_bytes", PARTIAL_CHUNK_BYTES
        ),
        full_chunk_bytes=_positive_int(
            dedupe.get("full_chunk_bytes"), "dedupe.full_chunk_bytes", FULL_CHUNK_BYTES
        ),
        policy=guardrails.policy_from_config(config),
    )


def load_dedupe_settings(
    config_path: str | os.PathLike[str] | None = None,
) -> DedupeSettings:
    """Load dedupe settings through the guardrail config validator.

    ``guardrails.load_config`` enforces ``secrets.provider == "infisical"``,
    ``forbid_dotenv``, and the absence of plaintext secret fields.
    """

    config = guardrails.load_config(config_path or DEFAULT_CONFIG_PATH)
    return settings_from_config(config)


# --------------------------------------------------------------------------- #
# Hashing primitives
# --------------------------------------------------------------------------- #


def partial_ranges(
    size_bytes: int, chunk_bytes: int = PARTIAL_CHUNK_BYTES
) -> tuple[tuple[int, int], ...]:
    """Return merged ``(start, end)`` byte ranges for the partial fingerprint.

    Files at or below one chunk are hashed whole.  Larger files use the first,
    middle, and last chunk; overlapping windows are merged so the hash is
    deterministic and no byte is fed to the digest twice.
    """

    if size_bytes <= 0:
        return ()
    if chunk_bytes <= 0:
        raise ValueError("chunk_bytes must be positive")
    if size_bytes <= chunk_bytes:
        return ((0, size_bytes),)

    ranges = [
        (0, min(chunk_bytes, size_bytes)),
        (size_bytes - min(chunk_bytes, size_bytes), size_bytes),
        (
            max(0, (size_bytes // 2) - (chunk_bytes // 2)),
            min(size_bytes, (size_bytes // 2) + (chunk_bytes - chunk_bytes // 2)),
        ),
    ]
    merged: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return tuple(merged)


def _read_range(handle: Any, start: int, end: int, buffer: int = FULL_CHUNK_BYTES) -> bytes:
    handle.seek(start)
    remaining = end - start
    parts: list[bytes] = []
    while remaining > 0:
        block = handle.read(min(buffer, remaining))
        if not block:
            break
        parts.append(block)
        remaining -= len(block)
    return b"".join(parts)


def compute_partial_hash(
    path: str | os.PathLike[str],
    size_bytes: int | None = None,
    chunk_bytes: int = PARTIAL_CHUNK_BYTES,
    *,
    policy: guardrails.GuardrailPolicy | None = None,
    anchor: str | os.PathLike[str] | None = None,
) -> str:
    """Return the hex SHA-256 of the merged partial ranges of ``path``.

    Reads happen only through the shared guarded-open contract so every ancestor
    component is validated and the opened handle identity is compared with the
    validated ``lstat`` before any bytes are read.
    """

    digest = hashlib.sha256()
    with guardrails.open_guarded_file(
        path, anchor=anchor, policy=policy
    ) as (handle, info):
        if size_bytes is None:
            size_bytes = int(info.st_size)
        elif int(info.st_size) != int(size_bytes):
            raise guardrails.GuardrailBlocked(
                "file size changed since inventory; refusing to hash"
            )
        if size_bytes <= 0:
            return digest.hexdigest()
        for start, end in partial_ranges(size_bytes, chunk_bytes):
            digest.update(_read_range(handle, start, end))
    return digest.hexdigest()


def compute_full_hash(
    path: str | os.PathLike[str],
    chunk_bytes: int = FULL_CHUNK_BYTES,
    *,
    policy: guardrails.GuardrailPolicy | None = None,
    anchor: str | os.PathLike[str] | None = None,
) -> str:
    """Stream ``path`` through SHA-256 without loading it into memory."""

    digest = hashlib.sha256()
    with guardrails.open_guarded_file(
        path, anchor=anchor, policy=policy
    ) as (handle, _info):
        while True:
            block = handle.read(chunk_bytes)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


class FileHasher:
    """Thin indirection so tests can count or replace hash operations."""

    def __init__(
        self,
        *,
        partial_chunk_bytes: int = PARTIAL_CHUNK_BYTES,
        full_chunk_bytes: int = FULL_CHUNK_BYTES,
        policy: guardrails.GuardrailPolicy | None = None,
        anchor: str | os.PathLike[str] | None = None,
    ) -> None:
        self.partial_chunk_bytes = partial_chunk_bytes
        self.full_chunk_bytes = full_chunk_bytes
        self.policy = policy
        self.anchor = anchor

    def partial(self, path: str, size_bytes: int) -> str:
        return compute_partial_hash(
            path,
            size_bytes,
            self.partial_chunk_bytes,
            policy=self.policy,
            anchor=self.anchor,
        )

    def full(self, path: str) -> str:
        return compute_full_hash(
            path,
            self.full_chunk_bytes,
            policy=self.policy,
            anchor=self.anchor,
        )


# --------------------------------------------------------------------------- #
# Statistics and deduplicator
# --------------------------------------------------------------------------- #


@dataclass
class DedupeStats:
    """Counters returned by :meth:`Deduplicator.run`."""

    size_groups: int = 0
    size_candidate_files: int = 0
    partial_hashed: int = 0
    partial_groups: int = 0
    full_hashed: int = 0
    duplicate_groups: int = 0
    duplicate_copies: int = 0
    reclaimable_bytes: int = 0
    hashing_errors: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "size_groups": self.size_groups,
            "size_candidate_files": self.size_candidate_files,
            "partial_hashed": self.partial_hashed,
            "partial_groups": self.partial_groups,
            "full_hashed": self.full_hashed,
            "duplicate_groups": self.duplicate_groups,
            "duplicate_copies": self.duplicate_copies,
            "reclaimable_bytes": self.reclaimable_bytes,
            "hashing_errors": self.hashing_errors,
        }


class Deduplicator:
    """Resolve exact duplicates and materialize ``duplicate_groups``."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        *,
        settings: DedupeSettings | None = None,
        hasher: FileHasher | None = None,
        policy: guardrails.GuardrailPolicy | None = None,
    ) -> None:
        self.connection = connection
        if self.connection.row_factory is None:
            self.connection.row_factory = sqlite3.Row
        self.settings = settings or DedupeSettings()
        self.policy = policy if policy is not None else self.settings.policy
        self.hasher = hasher or FileHasher(
            partial_chunk_bytes=self.settings.partial_chunk_bytes,
            full_chunk_bytes=self.settings.full_chunk_bytes,
            policy=self.policy,
        )

    # -- public API -------------------------------------------------------- #

    def run(self) -> DedupeStats:
        """Hash candidates and rebuild ``duplicate_groups`` in one transaction."""

        stats = DedupeStats()
        with self.connection:
            groups: list[tuple[str, int, list[list[sqlite3.Row]]]] = []
            for size_bytes, rows in self._size_collision_groups():
                stats.size_groups += 1
                stats.size_candidate_files += len(rows)
                copies = self._physical_copies(rows)
                if len(copies) < 2:
                    continue

                partial_buckets: dict[str, list[list[sqlite3.Row]]] = {}
                for copy_rows in copies:
                    valid_rows = self._validated_rows(copy_rows, stats)
                    if not valid_rows:
                        continue
                    digest = self._ensure_partial(valid_rows, stats)
                    if digest is not None:
                        partial_buckets.setdefault(digest, []).append(valid_rows)

                for partial_digest, partial_copies in partial_buckets.items():
                    if len(partial_copies) < 2:
                        continue
                    stats.partial_groups += 1
                    full_buckets: dict[str, list[list[sqlite3.Row]]] = {}
                    for copy_rows in partial_copies:
                        valid_rows = self._validated_rows(copy_rows, stats)
                        if not valid_rows:
                            continue
                        digest = self._ensure_full(valid_rows, stats)
                        if digest is not None:
                            full_buckets.setdefault(digest, []).append(valid_rows)
                    for digest, full_copies in full_buckets.items():
                        if len(full_copies) >= 2:
                            groups.append((digest, size_bytes, full_copies))

            stats.duplicate_groups, stats.duplicate_copies, stats.reclaimable_bytes = (
                self._materialize(groups)
            )

        logger.info(
            "dedupe complete: size_groups=%d partial_hashed=%d full_hashed=%d "
            "duplicate_groups=%d reclaimable_bytes=%d errors=%d",
            stats.size_groups,
            stats.partial_hashed,
            stats.full_hashed,
            stats.duplicate_groups,
            stats.reclaimable_bytes,
            stats.hashing_errors,
        )
        return stats

    # -- candidate selection ----------------------------------------------- #

    def _size_collision_groups(self) -> list[tuple[int, list[sqlite3.Row]]]:
        """Return active size groups containing at least two physical copies."""

        size_rows = self.connection.execute(
            "SELECT size_bytes, "
            "COUNT(DISTINCT COALESCE(inode_id, abs_path)) AS copy_count "
            "FROM files WHERE status = 'active' AND size_bytes > 0 "
            "GROUP BY size_bytes HAVING copy_count > 1 ORDER BY size_bytes"
        ).fetchall()
        groups: list[tuple[int, list[sqlite3.Row]]] = []
        for size_row in size_rows:
            rows = self.connection.execute(
                "SELECT file_id, abs_path, filename, size_bytes, mtime_utc, "
                "inode_id, is_reparse, partial_hash, full_hash, nlink "
                "FROM files WHERE status = 'active' AND size_bytes = ? "
                "ORDER BY abs_path",
                (size_row["size_bytes"],),
            ).fetchall()
            if rows:
                groups.append((int(size_row["size_bytes"]), list(rows)))
        return groups

    @staticmethod
    def _physical_copies(rows: Iterable[sqlite3.Row]) -> list[list[sqlite3.Row]]:
        """Group paths by physical file so hardlinks count once."""

        buckets: dict[str, list[sqlite3.Row]] = {}
        for row in rows:
            key = row["inode_id"] or f"path:{os.path.normcase(row['abs_path'])}"
            buckets.setdefault(str(key), []).append(row)
        return [
            sorted(bucket, key=lambda row: os.path.normcase(row["abs_path"]))
            for _key, bucket in sorted(buckets.items())
        ]

    # -- staged hashing ---------------------------------------------------- #

    def _row_state(self, row: sqlite3.Row) -> tuple[bool, str]:
        if int(row["is_reparse"] or 0):
            return False, "inventory row is marked as a reparse point"
        path = str(row["abs_path"])
        result = guardrails.check_guarded_path(
            path,
            policy=self.policy,
            allow_missing=False,
        )
        if not result.safe:
            return False, result.reason
        info = result.info
        if info is None or not stat.S_ISREG(info.st_mode):
            return False, "path is not a regular file"
        try:
            expected_size = int(row["size_bytes"])
        except (TypeError, ValueError):
            return False, "inventory size is unknown"
        if int(info.st_size) != expected_size:
            return False, "file size changed since inventory"
        stored_mtime = row["mtime_utc"]
        if not stored_mtime or to_utc_iso(info.st_mtime) != stored_mtime:
            return False, "file mtime changed since inventory"
        return True, ""

    def _clear_hashes(self, rows: Iterable[sqlite3.Row]) -> None:
        ids = [int(row["file_id"]) for row in rows]
        if not ids:
            return
        placeholders = ", ".join("?" for _ in ids)
        self.connection.execute(
            f"UPDATE files SET partial_hash = NULL, full_hash = NULL "
            f"WHERE file_id IN ({placeholders})",
            tuple(ids),
        )

    def _validated_rows(
        self, copy_rows: list[sqlite3.Row], stats: DedupeStats
    ) -> list[sqlite3.Row]:
        valid: list[sqlite3.Row] = []
        for row in copy_rows:
            ok, reason = self._row_state(row)
            if ok:
                valid.append(row)
                continue
            self._clear_hashes([row])
            stats.hashing_errors += 1
            logger.warning(
                "skipping unsafe or changed hash candidate (%s)",
                guardrails.redact_text(reason),
            )
        return valid

    def _ensure_partial(self, copy_rows: list[sqlite3.Row], stats: DedupeStats) -> str | None:
        representative = next(
            (row for row in copy_rows if row["partial_hash"]), copy_rows[0]
        )
        digest = representative["partial_hash"]
        if digest:
            self._propagate_hash(copy_rows, "partial_hash", digest)
            return str(digest)
        try:
            digest = self.hasher.partial(
                representative["abs_path"], int(representative["size_bytes"])
            )
        except OSError as error:
            stats.hashing_errors += 1
            self._clear_hashes(copy_rows)
            logger.warning(
                "cannot read candidate for partial hash (%s)",
                guardrails.redact_text(str(error)),
            )
            return None
        ok, reason = self._row_state(representative)
        if not ok:
            stats.hashing_errors += 1
            self._clear_hashes(copy_rows)
            logger.warning(
                "candidate changed while hashing (%s)",
                guardrails.redact_text(reason),
            )
            return None
        stats.partial_hashed += 1
        self._propagate_hash(copy_rows, "partial_hash", digest)
        return digest

    def _ensure_full(self, copy_rows: list[sqlite3.Row], stats: DedupeStats) -> str | None:
        representative = next(
            (row for row in copy_rows if row["full_hash"]), copy_rows[0]
        )
        digest = representative["full_hash"]
        if digest:
            self._propagate_hash(copy_rows, "full_hash", digest)
            return str(digest)
        try:
            digest = self.hasher.full(representative["abs_path"])
        except OSError as error:
            stats.hashing_errors += 1
            self._clear_hashes(copy_rows)
            logger.warning(
                "cannot read candidate for full hash (%s)",
                guardrails.redact_text(str(error)),
            )
            return None
        ok, reason = self._row_state(representative)
        if not ok:
            stats.hashing_errors += 1
            self._clear_hashes(copy_rows)
            logger.warning(
                "candidate changed while hashing (%s)",
                guardrails.redact_text(reason),
            )
            return None
        stats.full_hashed += 1
        self._propagate_hash(copy_rows, "full_hash", digest)
        return digest

    def _propagate_hash(
        self, copy_rows: list[sqlite3.Row], column: str, digest: str
    ) -> None:
        if column not in _HASH_COLUMNS:
            raise ValueError(f"unsupported hash column: {column}")
        missing = [
            row["file_id"]
            for row in copy_rows
            if row[column] != digest
        ]
        if missing:
            placeholders = ", ".join("?" for _ in missing)
            self.connection.execute(
                f"UPDATE files SET {column} = ? WHERE file_id IN ({placeholders})",
                (digest, *missing),
            )

    # -- materialization --------------------------------------------------- #

    def _materialize(
        self, groups: list[tuple[str, int, list[list[sqlite3.Row]]]]
    ) -> tuple[int, int, int]:
        now = utc_now_iso()
        rows: list[tuple[str, int, int, int, str, str]] = []
        for full_hash, size_bytes, copies in groups:
            file_count = len(copies)
            reclaimable = size_bytes * (file_count - 1)
            rows.append(
                (full_hash, size_bytes, file_count, reclaimable, now, now)
            )

        self.connection.executemany(
            "INSERT INTO duplicate_groups ("
            "full_hash, size_bytes, file_count, reclaimable_bytes, created_at, updated_at"
            ") VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(full_hash) DO UPDATE SET "
            "size_bytes = excluded.size_bytes, "
            "file_count = excluded.file_count, "
            "reclaimable_bytes = excluded.reclaimable_bytes, "
            "updated_at = excluded.updated_at",
            rows,
        )

        if rows:
            placeholders = ", ".join("?" for _ in rows)
            self.connection.execute(
                f"DELETE FROM duplicate_groups WHERE full_hash NOT IN ({placeholders})",
                tuple(row[0] for row in rows),
            )
        else:
            self.connection.execute("DELETE FROM duplicate_groups")

        return (
            len(rows),
            sum(len(copies) for _hash, _size, copies in groups),
            sum(size * (len(copies) - 1) for _hash, size, copies in groups),
        )


# --------------------------------------------------------------------------- #
# Config-driven entry point
# --------------------------------------------------------------------------- #


def dedupe_configured(
    database_path: str | os.PathLike[str],
    config_path: str | os.PathLike[str] | None = None,
    *,
    hasher: FileHasher | None = None,
) -> DedupeStats:
    """Run dedupe against an explicit database using validated config defaults."""

    settings = load_dedupe_settings(config_path)
    connection = connect_database(database_path)
    try:
        return Deduplicator(connection, settings=settings, hasher=hasher).run()
    finally:
        connection.close()
