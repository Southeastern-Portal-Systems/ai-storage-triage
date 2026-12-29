"""Deterministic synthetic multi-drive fixtures for triage tests.

The builder creates realistic clutter inside a caller-owned temporary directory:

* ``C_mock`` — active project, ``venv``/``node_modules``, ``.git``, ``.ssh``,
  ``AppData``, a fake ``Windows`` tree, duplicate downloads, and a junction.
* ``D_mock`` — canonical archive copy plus a second active project.
* ``E_mock`` — old backup copy, zero-byte file, stale file, and a quarantine folder.

Nothing here touches a live volume.  Tests must use :func:`synthetic_drives` (or
their own ``TemporaryDirectory``) and never pass a real drive root.
"""

from __future__ import annotations

import contextlib
import os
import sqlite3
import subprocess
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import triage_platform
import triage_schema_v5

DUPLICATE_PAYLOAD = b"triage synthetic duplicate payload v1\n" * 8
FAKE_ENV_PLACEHOLDER = "TRIAGE_FIXTURE_ONLY=placeholder-not-a-secret\n"

_UTC_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"

_REPO_ROOT = Path(__file__).resolve().parents[1]
_FIXTURE_PARENT = _REPO_ROOT / ".runtime" / "test-tmp"


def _fixture_parent() -> Path:
    """Return a temp parent outside the deny-listed ``AppData`` tree.

    ``tempfile.gettempdir()`` on Windows normally lives under
    ``%LOCALAPPDATA%\\Temp``.  The hard deny-list correctly blocks ``AppData``
    everywhere, so tests must not put a synthetic *drive root* underneath it.
    ``.runtime/`` is gitignored and is the artifact location defined by the
    roadmap, keeping fixtures temporary without weakening the guardrail.
    """

    _FIXTURE_PARENT.mkdir(parents=True, exist_ok=True)
    return _FIXTURE_PARENT


def _fixture_base(tmp_path: Path) -> Path:
    """Return a writable fixture base that is not on a deny-listed segment."""

    candidate = Path(tmp_path).expanduser()
    try:
        resolved = candidate.resolve()
    except OSError:
        resolved = candidate.absolute()
    parts = resolved.parts
    denied = "appdata" in {part.casefold() for part in parts}
    if not denied and len(parts) >= 2 and parts[0] == "/":
        denied = parts[1] in {"tmp", "proc", "sys", "dev"} or (
            len(parts) >= 3 and parts[1] == "var" and parts[2] == "tmp"
        )
    if denied:
        base = _fixture_parent() / "roots"
    else:
        base = resolved
    base.mkdir(parents=True, exist_ok=True)
    return base


def make_test_root(tmp_path: Path, name: str = "root") -> Path:
    """Return a resolved, guardrail-safe synthetic scan root inside ``tmp_path``.

    ``tmp_path`` is normally pytest's per-test temporary directory, but any
    writable directory works.  A parent that the guardrails deny (``AppData`` on
    Windows, ``/tmp`` / ``/proc`` / ``/sys`` / ``/dev`` on POSIX) is redirected to
    the repository's ``.runtime/test-tmp`` tree, so a synthetic root never lands
    inside a deny-listed segment.  The returned path is resolved so two spellings
    of the same directory compare equal.
    """

    base = _fixture_base(Path(tmp_path))
    root = base / name
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


def make_mock_volume(
    root: str | os.PathLike[str],
    *,
    serial: str | None = "TEST1234",
    label: str = "TESTVOL",
) -> triage_platform.VolumeIdentity:
    """Build a deterministic :class:`triage_platform.VolumeIdentity` for ``root``.

    The identity is synthetic: it is never read from a live Windows volume or a
    POSIX mount, so a fixture can assert serial/label behaviour on any host.
    """

    return triage_platform.VolumeIdentity(
        root=os.path.abspath(os.fspath(root)),
        serial=serial,
        label=label,
    )


@contextlib.contextmanager
def mock_platform_serial(
    serial: str | None = "TEST1234",
    *,
    kind: str | None = None,
) -> Iterator[None]:
    """Patch ``triage_scanner.resolve_volume`` with a synthetic identity.

    Every call returns a :class:`triage_platform.VolumeIdentity` bound to the
    requested path.  ``triage_executor._resolve_volume`` delegates to the scanner
    resolver at call time, so patching the scanner also covers the executor.  No
    live volume serial is probed and neither ``/proc`` nor ``/dev/disk`` is read.
    """

    import triage_scanner as scanner

    def _resolve(path: str | os.PathLike[str]) -> triage_platform.VolumeIdentity:
        identity = make_mock_volume(path, serial=serial)
        if kind is None:
            return identity
        return triage_platform.VolumeIdentity(
            identity.root, identity.serial, identity.label, kind
        )

    with mock.patch.object(scanner, "resolve_volume", side_effect=_resolve):
        yield


def host_protected_path(name: str) -> str:
    """Return a guardrail-protected absolute path that is native to this host.

    Windows uses ``C:\\Windows``; POSIX uses ``/proc``.  Both are on the static
    deny-list, so a test can assert "protected" refusal without hardcoding a
    Windows-only path.
    """

    if os.name == "nt":
        return "C:\\Windows\\System32\\" + name
    return "/proc/" + name


@dataclass(frozen=True)
class SyntheticDrives:
    """Paths created by :func:`build_synthetic_drives`."""

    root: Path
    drives: dict[str, Path]
    junction: Path | None
    duplicate_files: tuple[Path, ...]
    zero_byte_file: Path
    env_file: Path
    stale_file: Path

    @property
    def c_mock(self) -> Path:
        return self.drives["C"]

    @property
    def d_mock(self) -> Path:
        return self.drives["D"]

    @property
    def e_mock(self) -> Path:
        return self.drives["E"]


def _write(path: Path, content: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8", newline="\n")
    return path


def create_junction(link: Path, target: Path) -> Path | None:
    """Create a directory junction on Windows (or symlink elsewhere).

    Returns the link path, or ``None`` when the host refuses to create it.  Callers
    should skip reparse-specific assertions when ``None`` is returned; this keeps the
    guardrail suite portable without weakening it on Windows.
    """

    link.parent.mkdir(parents=True, exist_ok=True)
    if link.exists():
        return link

    if os.name != "nt":
        try:
            os.symlink(target, link, target_is_directory=True)
            return link
        except OSError:
            return None

    try:
        completed = subprocess.run(
            ["cmd.exe", "/c", "mklink", "/J", str(link), str(target)],
            capture_output=True,
            check=False,
            text=True,
        )
    except OSError:
        return None
    if completed.returncode == 0 and link.exists():
        return link

    # Fallback for hosts where junction creation is unavailable but symlink is not.
    try:
        os.symlink(target, link, target_is_directory=True)
        return link
    except OSError:
        return None


def remove_junction(path: Path | None) -> None:
    """Remove a junction/symlink without touching its target."""

    if path is None:
        return
    try:
        os.rmdir(path)
        return
    except OSError:
        pass
    try:
        os.unlink(path)
    except OSError:
        pass


def build_synthetic_drives(root: str | os.PathLike[str]) -> SyntheticDrives:
    """Populate ``root`` with ``C_mock``/``D_mock``/``E_mock`` fixture trees."""

    root_path = Path(root).resolve()
    root_path.mkdir(parents=True, exist_ok=True)
    _write(root_path / ".triage-fixture-root", "synthetic test data; safe to delete\n")

    c_mock = root_path / "C_mock"
    d_mock = root_path / "D_mock"
    e_mock = root_path / "E_mock"
    for drive in (c_mock, d_mock, e_mock):
        drive.mkdir(parents=True, exist_ok=True)

    # --- C: user profile, active project, and common clutter -----------------
    active_project = c_mock / "Users" / "Me" / "Documents" / "active-project"
    _write(active_project / "README.md", "# Active Project\n\nSynthetic fixture.\n")
    _write(active_project / "main.py", "print('fixture')\n")
    _write(active_project / "requirements.txt", "pytest\n")
    env_file = _write(active_project / ".env", FAKE_ENV_PLACEHOLDER)

    _write(
        c_mock / "Users" / "Me" / "Downloads" / "duplicate.bin",
        DUPLICATE_PAYLOAD,
    )
    _write(
        c_mock / "Users" / "Me" / "Downloads" / "Copy of IMG_0001.jpg",
        b"\xff\xd8\xff\xe0synthetic-jpeg-payload",
    )
    _write(
        c_mock / "Users" / "Me" / "AppData" / "Local" / "Temp" / "session.tmp",
        "temporary session data\n",
    )
    _write(c_mock / "repo" / ".git" / "config", "[core]\n\trepositoryformatversion = 0\n")
    _write(c_mock / "Users" / "Me" / ".ssh" / "known_hosts", "example.invalid ssh-ed25519\n")
    _write(c_mock / "Windows" / "System32" / "cmd.exe", b"MZ-synthetic\n")

    node_project = c_mock / "Projects" / "web"
    _write(node_project / "package.json", '{"name": "fixture-web"}\n')
    _write(node_project / "node_modules" / "left-pad" / "index.js", "module.exports = 1;\n")
    _write(c_mock / "venv" / "Scripts" / "python.exe", b"MZ-synthetic-venv\n")

    junction = create_junction(
        c_mock / "junction_to_active_project",
        active_project,
    )

    # --- D: canonical archive copy and second active project -----------------
    _write(d_mock / "Archive" / "duplicate.bin", DUPLICATE_PAYLOAD)
    _write(
        d_mock / "Projects" / "active-site" / "package.json",
        '{"name": "active-site"}\n',
    )
    _write(d_mock / "Projects" / "active-site" / "src" / "app.js", "export const ok = true;\n")
    (d_mock / "_QUARANTINE").mkdir(parents=True, exist_ok=True)

    # --- E: old backup, zero-byte file, and stale notes ----------------------
    old_backup = e_mock / "Old_Backup"
    _write(old_backup / "duplicate.bin", DUPLICATE_PAYLOAD)
    zero_byte_file = _write(old_backup / "empty.txt", b"")
    stale_file = _write(old_backup / "stale-notes.txt", "old notes\n")
    stale_time = time.time() - (900 * 24 * 60 * 60)
    os.utime(stale_file, (stale_time, stale_time))

    return SyntheticDrives(
        root=root_path,
        drives={"C": c_mock, "D": d_mock, "E": e_mock},
        junction=junction,
        duplicate_files=(
            c_mock / "Users" / "Me" / "Downloads" / "duplicate.bin",
            d_mock / "Archive" / "duplicate.bin",
            e_mock / "Old_Backup" / "duplicate.bin",
        ),
        zero_byte_file=zero_byte_file,
        env_file=env_file,
        stale_file=stale_file,
    )


def utc_days_ago(days: float) -> str:
    """Return a stored-format UTC timestamp ``days`` in the past."""

    moment = datetime.now(timezone.utc) - timedelta(days=days)
    return moment.strftime(_UTC_FORMAT)


def insert_scan_run(connection: sqlite3.Connection) -> int:
    """Insert a completed synthetic scan run and return its id.

    The run is stamped with the host's platform when the v5 ``platform`` column is
    present, so a Linux fixture does not silently resolve to ``windows`` (§2.3.5).
    """

    now = datetime.now(timezone.utc).strftime(_UTC_FORMAT)
    columns = {row[1] for row in connection.execute("PRAGMA table_info(scan_runs)")}
    if "platform" in columns:
        cursor = connection.execute(
            "INSERT INTO scan_runs (started_at, finished_at, status, platform) "
            "VALUES (?, ?, 'completed', ?)",
            (now, now, triage_platform.platform_kind()),
        )
    else:
        cursor = connection.execute(
            "INSERT INTO scan_runs (started_at, finished_at, status) "
            "VALUES (?, ?, 'completed')",
            (now, now),
        )
    connection.commit()
    run_id = cursor.lastrowid
    if run_id is None:
        raise RuntimeError("SQLite did not return a scan run id")
    return int(run_id)


def _resolved_platform(value: str | None) -> str:
    """Map a stored ``scan_runs.platform`` to a key kind (``NULL`` -> windows)."""

    if value is None:
        return "windows"
    if value in ("windows", "posix"):
        return value
    raise triage_platform.PlatformError(f"unsupported scan platform: {value!r}")


def _scan_run_platform_kind(connection: sqlite3.Connection, run_id: int) -> str:
    row = connection.execute(
        "SELECT platform FROM scan_runs WHERE run_id = ?", (int(run_id),)
    ).fetchone()
    return _resolved_platform(None if row is None else row[0])


def _file_platform_kind(connection: sqlite3.Connection, file_id: int) -> str:
    row = connection.execute(
        "SELECT r.platform FROM files f "
        "JOIN scan_runs r ON r.run_id = f.scan_run_id WHERE f.file_id = ?",
        (int(file_id),),
    ).fetchone()
    return _resolved_platform(None if row is None else row[0])


def file_identity_columns(
    abs_path: str | os.PathLike[str],
    rel_path: str | os.PathLike[str] | None = None,
    *,
    platform_kind: str = "windows",
) -> dict[str, str]:
    """Return the identity columns for a raw ``files`` insert.

    v5 identity is the key pair: ``path_key`` for ``abs_path`` and
    ``rel_path_key`` for ``(drive_serial, rel_path)``.  The result is an ordered
    ``dict`` (``rel_path``, ``abs_path``, ``path_key``, ``rel_path_key``); build
    the statement with ``", ".join(identity)`` and bind ``tuple(identity.values())``.
    A POSIX-pinned fixture passes ``platform_kind="posix"`` to keep case variants
    distinct.
    """

    absolute = os.path.abspath(os.fspath(abs_path))
    relative = os.fspath(rel_path) if rel_path is not None else absolute
    return {
        "rel_path": relative,
        "abs_path": absolute,
        "path_key": triage_schema_v5.compute_path_key(absolute, platform_kind),
        "rel_path_key": triage_schema_v5.compute_rel_path_key(relative, platform_kind),
    }


def insert_file_row(
    connection: sqlite3.Connection,
    abs_path: str | os.PathLike[str],
    *,
    run_id: int,
    size_bytes: int | None = None,
    inode_id: str | None = None,
    mtime_utc: str | None = None,
    ctime_utc: str | None = None,
    full_hash: str | None = None,
    partial_hash: str | None = None,
    filename: str | None = None,
    drive_serial: str | None = None,
    drive_label: str | None = None,
    rel_path: str | os.PathLike[str] | None = None,
    status: str = "active",
    nlink: int = 1,
    ext: str | None = None,
) -> int:
    """Insert one synthetic inventory row without scanning a real directory.

    The file does not need to exist on disk, but hashing tests should point
    ``abs_path`` at a real temporary file.  Path identity is built through
    :func:`file_identity_columns` with the run's recorded platform, so the
    mandatory ``path_key`` / ``rel_path_key`` columns always agree with the run.
    """

    path = os.path.abspath(os.fspath(abs_path))
    name = filename or os.path.basename(path)
    if size_bytes is None:
        try:
            size_bytes = os.stat(path, follow_symlinks=False).st_size
        except OSError:
            size_bytes = 0
    if mtime_utc is None:
        try:
            mtime_utc = datetime.fromtimestamp(
                os.lstat(path).st_mtime, timezone.utc
            ).strftime(_UTC_FORMAT)
        except OSError:
            mtime_utc = datetime.now(timezone.utc).strftime(_UTC_FORMAT)
    if ctime_utc is None:
        ctime_utc = datetime.now(timezone.utc).strftime(_UTC_FORMAT)
    identity = file_identity_columns(
        path, rel_path, platform_kind=_scan_run_platform_kind(connection, run_id)
    )
    columns = [
        "drive_serial",
        "drive_label",
        *identity.keys(),
        "parent_dir",
        "filename",
        "ext",
        "size_bytes",
        "mtime_utc",
        "ctime_utc",
        "inode_id",
        "nlink",
        "is_reparse",
        "partial_hash",
        "full_hash",
        "scan_run_id",
        "status",
    ]
    values = [
        drive_serial,
        drive_label,
        *identity.values(),
        os.path.dirname(path),
        name,
        ext if ext is not None else os.path.splitext(name)[1].lower(),
        size_bytes,
        mtime_utc,
        ctime_utc,
        inode_id,
        max(1, int(nlink)),
        0,
        partial_hash,
        full_hash,
        run_id,
        status,
    ]
    placeholders = ", ".join("?" for _ in columns)
    cursor = connection.execute(
        f"INSERT INTO files ({', '.join(columns)}) VALUES ({placeholders})",
        values,
    )
    connection.commit()
    file_id = cursor.lastrowid
    if file_id is None:
        raise RuntimeError("SQLite did not return a file id")
    return int(file_id)


def insert_quarantine_action_row(
    connection: sqlite3.Connection,
    file_id: int | None,
    *,
    original_path: str | os.PathLike[str],
    batch_id: str,
    moved_at: str,
    quarantine_path: str | os.PathLike[str],
    status: str = "quarantined",
    size_bytes: int = 100,
    source: str = "llm",
    confidence: float = 0.95,
    reason: str = "fixture quarantine action",
    sha256: str | None = None,
    drive_root: str | os.PathLike[str] | None = None,
    drive_serial: str | None = None,
    quarantine_root: str | os.PathLike[str] | None = None,
    batch_rel_path: str | os.PathLike[str] | None = None,
    original_path_key: str | None = None,
    platform_kind: str | None = None,
) -> int:
    """Insert one synthetic ``quarantine_actions`` row and return its id.

    The four volume-identity columns default to ``NULL``; a fixture that already
    models a batch passes them explicitly.  Slice 4f binds ``original_path_key`` so
    the v5 key trigger accepts the row: an explicit ``original_path_key`` is bound
    verbatim (for a deliberate bad-key case), otherwise the key is computed with the
    explicit ``platform_kind``, else the linked file's recorded ``scan_runs.platform``,
    else ``windows``.  The column is added to the statement only when
    ``quarantine_actions`` has it, so the helper still works on a v4 database.
    """

    original = os.fspath(original_path)
    columns = [
        "batch_id",
        "file_id",
        "original_path",
        "quarantine_path",
        "size_bytes",
        "decision_source",
        "confidence",
        "reason",
        "status",
        "moved_at",
        "sha256",
        "drive_root",
        "drive_serial",
        "quarantine_root",
        "batch_rel_path",
    ]
    values = [
        batch_id,
        file_id,
        original,
        os.fspath(quarantine_path),
        size_bytes,
        source,
        confidence,
        reason,
        status,
        moved_at,
        sha256,
        os.fspath(drive_root) if drive_root is not None else None,
        drive_serial,
        os.fspath(quarantine_root) if quarantine_root is not None else None,
        os.fspath(batch_rel_path) if batch_rel_path is not None else None,
    ]
    action_columns = {
        row[1] for row in connection.execute("PRAGMA table_info('quarantine_actions')")
    }
    if "original_path_key" in action_columns:
        if original_path_key is None:
            if platform_kind is not None:
                kind = platform_kind
            elif file_id is not None:
                kind = _file_platform_kind(connection, file_id)
            else:
                kind = "windows"
            original_path_key = triage_schema_v5.compute_path_key(original, kind)
        columns.append("original_path_key")
        values.append(original_path_key)
    placeholders = ", ".join("?" for _ in columns)
    cursor = connection.execute(
        f"INSERT INTO quarantine_actions ({', '.join(columns)}) "
        f"VALUES ({placeholders})",
        values,
    )
    connection.commit()
    action_id = cursor.lastrowid
    if action_id is None:
        raise RuntimeError("SQLite did not return a quarantine action id")
    return int(action_id)


def set_file_path(
    connection: sqlite3.Connection,
    file_id: int,
    abs_path: str | os.PathLike[str],
    *,
    rel_path: str | os.PathLike[str] | None = None,
    status: str | None = None,
    platform_kind: str | None = None,
) -> None:
    """Repoint one ``files`` row without hand-writing its path columns.

    The stored path keeps the exact form it is given: a fixture that forges a
    traversal or alternate-data-stream value must be able to persist that form,
    so only a *relative* input is made absolute.  ``path_key`` / ``rel_path_key``
    are recomputed too, from the file's run platform unless ``platform_kind`` is
    given, so a direct path update never leaves a stale identity key.
    """

    absolute = os.fspath(abs_path)
    if not os.path.isabs(absolute):
        absolute = os.path.abspath(absolute)
    relative = os.fspath(rel_path) if rel_path is not None else absolute
    kind = (
        platform_kind
        if platform_kind is not None
        else _file_platform_kind(connection, file_id)
    )
    name = os.path.basename(absolute)
    assignments = [
        "rel_path = ?",
        "abs_path = ?",
        "parent_dir = ?",
        "filename = ?",
        "ext = ?",
        "path_key = ?",
        "rel_path_key = ?",
    ]
    values: list[object] = [
        relative,
        absolute,
        os.path.dirname(absolute),
        name,
        os.path.splitext(name)[1].lower(),
        triage_schema_v5.compute_path_key(absolute, kind),
        triage_schema_v5.compute_rel_path_key(relative, kind),
    ]
    if status is not None:
        assignments.append("status = ?")
        values.append(status)
    values.append(file_id)
    connection.execute(
        f"UPDATE files SET {', '.join(assignments)} WHERE file_id = ?", values
    )
    connection.commit()


#: Derived sidecar fields that are *expected* to change when the database moves from
#: v4 to v5 (roadmap §2.4): the schema stamp and every digest that folds it in.  The
#: golden replay masks exactly these so the frozen pre-v5 payload stays useful for the
#: stable keys and values around them.
V5_DERIVED_KEYS = frozenset(
    {
        "database_schema_version",
        "triage_db_sha256",
        "snapshot_id",
        "projection_sha256",
        "input_snapshot_ids",
    }
)


def mask_v5_derived(value: object) -> object:
    """Replace the documented v5-derived fields with a stable sentinel."""

    if isinstance(value, dict):
        return {
            key: "<v5-derived>" if key in V5_DERIVED_KEYS else mask_v5_derived(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [mask_v5_derived(item) for item in value]
    return value


@contextlib.contextmanager
def synthetic_drives() -> Iterator[SyntheticDrives]:
    """Yield fixtures backed by ``tempfile.TemporaryDirectory`` and clean them up."""

    with tempfile.TemporaryDirectory(
        prefix="triage-fixture-", dir=_fixture_parent()
    ) as temporary:
        fixtures = build_synthetic_drives(Path(temporary))
        try:
            yield fixtures
        finally:
            remove_junction(fixtures.junction)
