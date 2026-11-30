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
import subprocess
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

DUPLICATE_PAYLOAD = b"triage synthetic duplicate payload v1\n" * 8
FAKE_ENV_PLACEHOLDER = "TRIAGE_FIXTURE_ONLY=placeholder-not-a-secret\n"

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
