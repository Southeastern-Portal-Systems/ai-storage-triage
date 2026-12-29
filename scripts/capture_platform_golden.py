"""Capture the Windows-observable golden baseline for the ``v0.3.0`` Linux port.

One-shot local harness from roadmap milestone M1 / Slice 1.  It records the exact
behaviour of the host-filesystem seams that ``triage_platform`` must preserve, so
"Windows stays bit-identical" becomes measurable instead of argued.

Hermeticity contract:

* only string-level helpers are exercised; no real volume, drive, or user file is
  read (``GetVolumeInformationW``, ``os.path.exists`` and ``os.stat`` are replaced
  with synthetic stand-ins),
* the sidecar surface is read from an in-memory SQLite database seeded from
  hard-coded fixture rows,
* no network, model, subprocess, or ``.env`` access.

Output is deterministic: the same tree always renders byte-identical JSON.
Relative-path cases are recorded with the machine-specific current-working-directory
anchors replaced by ``<cwd>`` / ``<cwd-parent>`` / ``<cwd-drive>`` tokens so the
fixture is host independent (see :func:`_portable_cwd`).

Usage::

    py scripts/capture_platform_golden.py            # write the fixture
    py scripts/capture_platform_golden.py --check    # verify, write nothing
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import types
from pathlib import Path
from typing import Any, Callable
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import triage_executor_fs as executor_fs  # noqa: E402
import triage_executor_paths as executor_paths  # noqa: E402
import triage_guardrails as guardrails  # noqa: E402
import triage_scanner as scanner  # noqa: E402
import triage_schema as schema  # noqa: E402
import triage_sidecar as sidecar  # noqa: E402

GOLDEN_SCHEMA = "platform-windows-golden/1"
SIDECAR_GOLDEN_SCHEMA = "platform-windows-sidecar-golden/1"
BASELINE_COMMIT = "5cb0b62"
GOLDEN_PATH = REPO_ROOT / "tests" / "fixtures" / "platform_windows_golden.json"
SIDECAR_GOLDEN_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "platform_windows_sidecar_golden.json"
)

#: Modules whose behaviour this fixture freezes.  Hashes are provenance only; the
#: replay test asserts behaviour, never these digests, because later slices move
#: code without changing observable output.
PROVENANCE_FILES = (
    "triage_scanner.py",
    "triage_guardrails.py",
    "triage_executor_paths.py",
    "triage_executor_fs.py",
    "triage_sidecar.py",
)

SIDECAR_TIMESTAMP = "2026-12-29T00:00:00.000000Z"

#: §2.7 surface 1 - volume root resolution, including UNC and extended-length forms
#: plus the three relative forms whose answer is derived from the process cwd.
VOLUME_ROOT_CASES: tuple[dict[str, Any], ...] = (
    {"label": "drive-root-c", "path": "C:\\", "cwd_derived": False},
    {"label": "drive-root-e", "path": "E:\\", "cwd_derived": False},
    {
        "label": "nested-backslash",
        "path": "C:\\Users\\ryand\\Documents\\report.pdf",
        "cwd_derived": False,
    },
    {
        "label": "nested-forward-slash",
        "path": "C:/Users/ryand/Documents/report.pdf",
        "cwd_derived": False,
    },
    {
        "label": "nested-mixed-separators",
        "path": "E:/Archive\\docs/report.pdf",
        "cwd_derived": False,
    },
    {
        "label": "quarantine-path",
        "path": "D:\\_QUARANTINE\\batch-0001\\Archive\\a.bin",
        "cwd_derived": False,
    },
    {
        "label": "unc-share",
        "path": "\\\\server\\share\\folder\\file.txt",
        "cwd_derived": False,
    },
    {
        "label": "extended-length",
        "path": "\\\\?\\C:\\very\\long\\path\\file.txt",
        "cwd_derived": False,
    },
    {"label": "trailing-separator", "path": "F:\\Archive\\", "cwd_derived": False},
    {"label": "relative-bare", "path": "relative\\file.txt", "cwd_derived": True},
    {"label": "relative-dot", "path": ".\\relative\\file.txt", "cwd_derived": True},
    {"label": "relative-parent", "path": "..\\up\\file.txt", "cwd_derived": True},
)

DRIVE_LETTER_CASES: tuple[str, ...] = (
    "C:\\",
    "e:\\archive\\x.txt",
    "\\\\server\\share\\x",
    "F:/Mixed/Case/File.TXT",
)

#: §2.7 surface 2 - volume identity under a fake ``GetVolumeInformationW``.
VOLUME_IDENTITY_CASES: tuple[dict[str, Any], ...] = (
    {
        "label": "success-serial-and-label",
        "path": "E:\\Archive\\docs\\report.pdf",
        "serial": 0x1A2B3C4D,
        "volume_label": "ARCHIVE-E",
        "success": True,
    },
    {
        "label": "zero-serial-empty-label",
        "path": "C:\\Users\\ryand\\Documents\\report.pdf",
        "serial": 0,
        "volume_label": "",
        "success": True,
    },
    {
        "label": "api-failure",
        "path": "D:\\Archive\\misc\\unknown.dat",
        "serial": 0x11111111,
        "volume_label": "IGNORED-ON-FAILURE",
        "success": False,
    },
    {
        "label": "unc-root",
        "path": "\\\\server\\share\\folder\\file.txt",
        "serial": 0x0000BEEF,
        "volume_label": "SHARE",
        "success": True,
    },
)

#: §2.7 surface 3a - volume-anchor availability, with ``os.path.exists`` faked.
MOUNT_AVAILABLE_CASES: tuple[dict[str, Any], ...] = (
    {
        "label": "anchor-present",
        "path": "E:\\data\\file.txt",
        "exists": True,
        "raises": False,
    },
    {
        "label": "anchor-missing",
        "path": "E:\\data\\file.txt",
        "exists": False,
        "raises": False,
    },
    {
        "label": "probe-oserror",
        "path": "Z:\\gone\\file.txt",
        "exists": False,
        "raises": True,
    },
)

#: §2.7 surface 3b - same-device decision, with ``os.stat`` faked per path.
SAME_MOUNT_CASES: tuple[dict[str, Any], ...] = (
    {
        "label": "same-device",
        "first": "E:\\a.bin",
        "second": "E:\\q\\a.bin",
        "devices": {"E:\\a.bin": 7, "E:\\q\\a.bin": 7},
        "missing": [],
    },
    {
        "label": "different-device",
        "first": "E:\\a.bin",
        "second": "D:\\q\\a.bin",
        "devices": {"E:\\a.bin": 7, "D:\\q\\a.bin": 9},
        "missing": [],
    },
    {
        "label": "second-stat-oserror",
        "first": "E:\\a.bin",
        "second": "Z:\\q\\a.bin",
        "devices": {"E:\\a.bin": 7},
        "missing": ["Z:\\q\\a.bin"],
    },
)

#: §2.7 surface 5 - 40-path deny-list corpus: system roots, component denials, cloud
#: sync, browser profiles, secret names/suffixes, an invalid path form, and the
#: normal user paths that must stay exportable.
PROTECTED_PATH_CORPUS: tuple[str, ...] = (
    # -- root-level system directories ---------------------------------------
    "C:\\Windows\\System32\\cmd.exe",
    "C:\\Program Files\\App\\app.exe",
    "C:\\Program Files (x86)\\Legacy\\app.exe",
    "C:\\ProgramData\\Vendor\\config.ini",
    "C:\\Recovery\\WindowsRE\\boot.sdi",
    "C:\\PerfLogs\\Data\\perf.etl",
    "C:\\$Recycle.Bin\\S-1-5-21\\deleted.txt",
    "D:\\System Volume Information\\indexer.log",
    # -- denied components anywhere in the path ------------------------------
    "E:\\Users\\ryand\\AppData\\Local\\Temp\\file.tmp",
    "E:\\Projects\\repo\\.git\\config",
    "C:\\Users\\ryand\\.ssh\\id_ed25519",
    "C:\\Users\\ryand\\NTUSER.DAT",
    "C:\\Users\\ryand\\ntuser.ini",
    "C:\\pagefile.sys",
    "C:\\hiberfil.sys",
    "C:\\swapfile.sys",
    "F:\\Backups\\Windows\\old\\file.bin",
    # -- cloud-sync roots ----------------------------------------------------
    "C:\\Users\\ryand\\OneDrive\\Documents\\notes.docx",
    "C:\\Users\\ryand\\Dropbox\\Photos\\a.jpg",
    "C:\\Users\\ryand\\Google Drive\\Work\\sheet.xlsx",
    "C:\\Users\\ryand\\iCloud Drive\\Mail\\a.eml",
    # -- browser profiles (consecutive component sequences) ------------------
    "E:\\Backup\\Google\\Chrome\\User Data\\Default\\History",
    "E:\\Backup\\Microsoft\\Edge\\User Data\\Default\\Preferences",
    "E:\\Backup\\Mozilla\\Firefox\\Profiles\\abc.default\\cookies.sqlite",
    "E:\\Backup\\BraveSoftware\\Brave-Browser\\User Data\\Default\\Bookmarks",
    "E:\\Backup\\Opera Software\\Opera Stable\\Login Data",
    "E:\\Backup\\Vivaldi\\User Data\\Default\\History",
    # -- secret names, suffixes, and path tails ------------------------------
    "E:\\Archive\\project\\.env",
    "E:\\Archive\\project\\.env.local",
    "E:\\Archive\\keys\\server.pem",
    "E:\\Archive\\keys\\id_rsa",
    "E:\\Archive\\certs\\keystore.p12",
    "E:\\Archive\\aws\\.aws\\credentials",
    "E:\\Archive\\deploy\\secrets.yaml",
    # -- normal user paths that must remain exportable -----------------------
    "E:\\Archive\\docs\\report.pdf",
    "E:\\Media\\2024\\holiday.jpg",
    "D:\\Projects\\notes\\todo.txt",
    "C:\\Users\\ryand\\Documents\\resume.docx",
    "E:\\Downloads\\installer.msi",
    # -- invalid path form fails closed --------------------------------------
    "\\\\?\\C:\\Temp\\file.txt",
)

_UTC = "2026-12-29T00:00:00.000000Z"


def _portable_cwd(value: str) -> str:
    """Replace machine-specific cwd anchors with stable tokens.

    Mirror of ``tests/test_platform.py::_portable_cwd``; both must stay in sync.
    """

    cwd = os.getcwd()
    drive = os.path.splitdrive(cwd)[0]
    parent = os.path.dirname(cwd)
    replacements = [(cwd, "<cwd>"), (parent, "<cwd-parent>")]
    if drive:
        replacements.append((drive + os.sep, "<cwd-drive>\\"))
    normalized = value
    for needle, token in replacements:
        if needle and needle in normalized:
            normalized = normalized.replace(needle, token)
    return normalized


def _sha256_text_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def capture_volume_root() -> list[dict[str, Any]]:
    results = []
    for case in VOLUME_ROOT_CASES:
        raw = str(executor_paths._volume_root(case["path"]))
        result = _portable_cwd(raw) if case["cwd_derived"] else raw
        results.append(
            {
                "label": case["label"],
                "path": case["path"],
                "cwd_derived": case["cwd_derived"],
                "result": result,
            }
        )
    return results


def capture_drive_letter() -> list[dict[str, Any]]:
    return [
        {"path": path, "result": scanner.drive_letter(path)}
        for path in DRIVE_LETTER_CASES
    ]


class _FakeKernel32:
    """Stand-in for ``kernel32`` that never touches a real volume."""

    def __init__(self, *, serial: int, label: str, success: bool) -> None:
        self._serial = serial
        self._label = label
        self._success = success
        self.queried_roots: list[str | None] = []

    def GetVolumeInformationW(  # noqa: N802 - mirrors the Win32 export name
        self,
        root: Any,
        label_buffer: Any,
        label_length: int,
        serial_pointer: Any,
        max_component_pointer: Any,
        filesystem_flags_pointer: Any,
        filesystem_buffer: Any,
        filesystem_length: int,
    ) -> int:
        self.queried_roots.append(getattr(root, "value", None))
        if not self._success:
            return 0
        serial_pointer._obj.value = self._serial
        label_buffer.value = self._label
        return 1


def capture_volume_identity() -> list[dict[str, Any]]:
    results = []
    for case in VOLUME_IDENTITY_CASES:
        kernel = _FakeKernel32(
            serial=case["serial"],
            label=case["volume_label"],
            success=case["success"],
        )
        loader = lambda *_args, **_kwargs: kernel  # noqa: E731
        with mock.patch("ctypes.WinDLL", loader, create=True):
            identity = scanner.resolve_volume(case["path"])
        results.append(
            {
                "label": case["label"],
                "path": case["path"],
                "mock": {
                    "serial": case["serial"],
                    "volume_label": case["volume_label"],
                    "success": case["success"],
                },
                "queried_roots": list(kernel.queried_roots),
                "result": {
                    "root": identity.root,
                    "serial": identity.serial,
                    "label": identity.label,
                },
            }
        )
    return results


def capture_mount_available() -> list[dict[str, Any]]:
    import triage_executor  # noqa: F401 - warm the facade before patching

    results = []
    for case in MOUNT_AVAILABLE_CASES:
        queried: list[str] = []

        def _exists(
            path: Any,
            _case: dict[str, Any] = case,
            _queried: list[str] = queried,
        ) -> bool:
            _queried.append(str(path))
            if _case["raises"]:
                raise OSError("synthetic volume probe failure")
            return bool(_case["exists"])

        with mock.patch.object(executor_paths.os.path, "exists", _exists):
            available = executor_paths._drive_available(case["path"])
        results.append(
            {
                "label": case["label"],
                "path": case["path"],
                "mock": {"exists": case["exists"], "raises": case["raises"]},
                "queried": list(queried),
                "result": available,
            }
        )
    return results


def capture_same_mount() -> list[dict[str, Any]]:
    results = []
    for case in SAME_MOUNT_CASES:
        observed: list[dict[str, Any]] = []

        def _stat(
            path: Any,
            _case: dict[str, Any] = case,
            _observed: list[dict[str, Any]] = observed,
            **kwargs: Any,
        ) -> Any:
            name = str(path)
            _observed.append(
                {
                    "path": name,
                    "follow_symlinks": kwargs.get("follow_symlinks"),
                    "st_dev": _case["devices"].get(name),
                }
            )
            if name in _case["missing"]:
                raise FileNotFoundError(name)
            return types.SimpleNamespace(st_dev=_case["devices"][name])

        with mock.patch.object(executor_fs.os, "stat", _stat):
            same = executor_fs._same_device(case["first"], case["second"])
        results.append(
            {
                "label": case["label"],
                "first": case["first"],
                "second": case["second"],
                "mock": {
                    "devices": dict(case["devices"]),
                    "missing": list(case["missing"]),
                },
                "observed": list(observed),
                "result": same,
            }
        )
    return results


def capture_deny_tuples() -> dict[str, list[list[str]]]:
    return {
        "root_deny": [
            [entry, label] for entry, label in guardrails._ROOT_DENY_DIRECTORIES
        ],
        "component_deny": [
            [entry, label] for entry, label in guardrails._COMPONENT_DENY
        ],
    }


def capture_protected_path_name() -> list[dict[str, Any]]:
    results = []
    for path in PROTECTED_PATH_CORPUS:
        blocked, reason = guardrails.is_protected_path_name(path)
        results.append({"path": path, "blocked": blocked, "reason": reason})
    return results


def _sidecar_rows() -> tuple[tuple[str, str, str | None, int, str | None], ...]:
    return (
        (
            "E:\\Archive\\docs\\report.pdf",
            "Archive\\docs\\report.pdf",
            "VOL-E-0001",
            1000,
            "a" * 64,
        ),
        (
            "E:\\Clutter\\cache\\temp.bin",
            "Clutter\\cache\\temp.bin",
            "VOL-E-0001",
            300,
            None,
        ),
        (
            "D:\\Archive\\misc\\unknown.dat",
            "Archive\\misc\\unknown.dat",
            None,
            0,
            None,
        ),
    )


def capture_sidecar() -> dict[str, Any]:
    """Render the ``triage-sidecar/1`` entry surface from an in-memory database."""

    connection = schema.connect_database(":memory:")
    try:
        connection.execute(
            "INSERT INTO scan_runs (started_at, finished_at, status, platform) "
            "VALUES (?, ?, 'completed', 'windows')",
            (_UTC, _UTC),
        )
        run_id_row = connection.execute(
            "SELECT MAX(run_id) FROM scan_runs"
        ).fetchone()
        run_id = int(run_id_row[0])
        for abs_path, rel_path, serial, size_bytes, full_hash in _sidecar_rows():
            filename = os.path.basename(abs_path)
            connection.execute(
                "INSERT INTO files ("
                "drive_serial, drive_label, rel_path, abs_path, parent_dir, "
                "filename, ext, size_bytes, mtime_utc, ctime_utc, inode_id, nlink, "
                "is_reparse, partial_hash, full_hash, scan_run_id, status, "
                "path_key, rel_path_key"
                ") VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 1, 0, NULL, ?, ?, "
                "'active', ?, ?)",
                (
                    serial,
                    rel_path,
                    abs_path,
                    os.path.dirname(abs_path),
                    filename,
                    os.path.splitext(filename)[1].lower(),
                    size_bytes,
                    _UTC,
                    _UTC,
                    full_hash,
                    run_id,
                    schema.compute_path_key(abs_path, "windows"),
                    schema.compute_rel_path_key(rel_path, "windows"),
                ),
            )
        connection.commit()

        surfaces: dict[str, Any] = {}
        for label, kwargs in (
            ("no_root_filter", {}),
            ("root_relative", {"root": "E:\\"}),
        ):
            payload = sidecar.export_sidecar(
                connection, generated_at=SIDECAR_TIMESTAMP, **kwargs
            )
            surfaces[label] = {
                "filters": dict(payload["snapshot"]["filters"]),
                "schema_version": payload["schema_version"],
                "entries": [
                    {
                        "raw_path": artifact["raw_path"],
                        "volume_serial": artifact["volume_serial"],
                    }
                    for artifact in payload["artifacts"]
                ],
            }
        return surfaces
    finally:
        connection.close()


# --- §2.4 sidecar additive baseline ---------------------------------------- #

#: Rows for the D3 additive contract: a Windows volume serial, a NULL serial,
#: and a second serial row used to prove a path filter narrows the projection.
_SIDECAR_GOLDEN_ROWS: tuple[tuple[str, str, str | None, int, str | None], ...] = (
    (r"E:\Archive\docs\report.pdf", r"Archive\docs\report.pdf", "A1B2C3D4", 1000, "a" * 64),
    (r"D:\Archive\misc\unknown.dat", r"Archive\misc\unknown.dat", None, 0, None),
    (r"E:\Clutter\cache\temp.bin", r"Clutter\cache\temp.bin", "A1B2C3D4", 300, None),
)


def _seed_sidecar_database(
    rows: tuple[tuple[str, str, str | None, int, str | None], ...],
) -> Any:
    """Build an in-memory database seeded from hard-coded rows (no real files)."""

    connection = schema.connect_database(":memory:")
    connection.execute(
        "INSERT INTO scan_runs (started_at, finished_at, status, platform) "
        "VALUES (?, ?, 'completed', 'windows')",
        (_UTC, _UTC),
    )
    run_id = int(
        connection.execute("SELECT MAX(run_id) FROM scan_runs").fetchone()[0]
    )
    for abs_path, rel_path, serial, size_bytes, full_hash in rows:
        filename = os.path.basename(abs_path)
        connection.execute(
            "INSERT INTO files ("
            "drive_serial, drive_label, rel_path, abs_path, parent_dir, "
            "filename, ext, size_bytes, mtime_utc, ctime_utc, inode_id, nlink, "
            "is_reparse, partial_hash, full_hash, scan_run_id, status, "
            "path_key, rel_path_key"
            ") VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 1, 0, NULL, ?, ?, "
            "'active', ?, ?)",
            (
                serial,
                rel_path,
                abs_path,
                os.path.dirname(abs_path),
                filename,
                os.path.splitext(filename)[1].lower(),
                size_bytes,
                _UTC,
                _UTC,
                full_hash,
                run_id,
                schema.compute_path_key(abs_path, "windows"),
                schema.compute_rel_path_key(rel_path, "windows"),
            ),
        )
    connection.commit()
    return connection


def capture_sidecar_golden() -> dict[str, Any]:
    """Full ``triage-sidecar/1`` payloads used by the §2.4 additive comparison.

    Two cases share one snapshot: ``no_root_filter`` (every entry, covering a
    Windows volume serial and a NULL serial) and ``path_prefix_exact`` (the same
    rows narrowed by a filter).  The payloads include the derived fields §2.4
    masks, because the fixture is the pre-change side of that comparison.
    """

    connection = _seed_sidecar_database(_SIDECAR_GOLDEN_ROWS)
    try:
        cases: dict[str, Any] = {}
        for label, kwargs in (
            ("no_root_filter", {}),
            ("path_prefix_exact", {"path_prefix": r"E:\Archive\docs\report.pdf"}),
        ):
            cases[label] = sidecar.export_sidecar(
                connection, generated_at=SIDECAR_TIMESTAMP, **kwargs
            )
        return cases
    finally:
        connection.close()


def capture_key_order(cases: dict[str, Any]) -> dict[str, Any]:
    """Exact key order per case, captured before ``sort_keys`` can hide it.

    ``render()`` sorts keys, so the fixture text alone cannot prove a payload's
    insertion order.  These lists are the pre-change record: a later slice that
    inserts, renames or moves a key ahead of another one fails the replay.
    """

    return {
        label: {
            "top_level_keys": list(payload),
            "entry_keys": list(payload["artifacts"][0]) if payload["artifacts"] else [],
        }
        for label, payload in cases.items()
    }


def build_sidecar_fixture() -> dict[str, Any]:
    """Return the §2.4 sidecar golden payload (pure data, no real I/O)."""

    cases = capture_sidecar_golden()
    return {
        "schema": SIDECAR_GOLDEN_SCHEMA,
        "baseline": {
            "commit": BASELINE_COMMIT,
            "platform_kind": "windows",
            "sidecar_schema_version": sidecar.SCHEMA_VERSION,
            "generated_at": SIDECAR_TIMESTAMP,
            "notes": (
                "Captured from unmodified 5cb0b62 before any v0.3.0 code moved. "
                "The §2.4 additive contract strips volume_serial_kind and masks "
                "the six derived fields (database_schema_version, triage_db_sha256, "
                "snapshot_id, both input_snapshot_ids database entries, and "
                "projection_sha256) before deep equality. Do not regenerate."
            ),
        },
        "key_order": capture_key_order(cases),
        "cases": cases,
    }


def build_fixture() -> dict[str, Any]:
    """Return the full golden fixture payload (pure data, no I/O beyond this tree)."""

    deny = capture_deny_tuples()
    return {
        "schema": GOLDEN_SCHEMA,
        "baseline": {
            "commit": BASELINE_COMMIT,
            "platform_kind": "windows",
            "os_name": os.name,
            "source_sha256": {
                name: _sha256_text_file(REPO_ROOT / name) for name in PROVENANCE_FILES
            },
            "notes": (
                "Captured before any v0.3.0 code moved. Do not regenerate: this file "
                "is the pre-change Windows baseline that triage_platform must preserve. "
                "Relative-path results are recorded against <cwd> tokens."
            ),
        },
        "surfaces": {
            "volume_root": capture_volume_root(),
            "drive_letter": capture_drive_letter(),
            "volume_identity": capture_volume_identity(),
            "mount_available": capture_mount_available(),
            "same_mount": capture_same_mount(),
            "root_deny": deny["root_deny"],
            "component_deny": deny["component_deny"],
            "protected_path_name": capture_protected_path_name(),
            "sidecar": capture_sidecar(),
        },
    }


def render(fixture: dict[str, Any]) -> str:
    """Render the canonical fixture text: sorted keys, two-space indent, trailing LF."""

    return json.dumps(fixture, indent=2, sort_keys=True) + "\n"


def main(
    argv: list[str] | None = None,
    *,
    build: Callable[[], dict[str, Any]] = build_fixture,
    build_sidecar: Callable[[], dict[str, Any]] = build_sidecar_fixture,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--output", type=Path, default=GOLDEN_PATH, help="fixture path to write"
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare the live surfaces with the fixtures instead of writing",
    )
    args = parser.parse_args(argv)

    targets = (
        (args.output, render(build())),
        (SIDECAR_GOLDEN_PATH, render(build_sidecar())),
    )

    if args.check:
        stale = [
            path
            for path, text in targets
            if not path.exists()
            or path.read_text(encoding="utf-8") != text
        ]
        for path in stale:
            print(f"golden fixture is stale: {path}")
        if stale:
            return 1
        for path, _text in targets:
            print(f"golden fixture matches live behaviour: {path}")
        return 0

    for path, text in targets:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {path} ({len(text.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
