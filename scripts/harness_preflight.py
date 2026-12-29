#!/usr/bin/env python3
"""Deterministic read-only preflight for custom-harness runs.

Checks the git baseline, py_compile for triage_*.py without writing bytecode
into the repository, optional SQLite inventory SHA-256 invariance, and an
optional Infisical presence-only key check that never emits secret values.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import py_compile
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_EXPECTED_BRANCH: str | None = None
DEFAULT_EXPECTED_HEAD: str | None = None
DEFAULT_EXPECTED_DB_SHA256: str | None = None
DEFAULT_INFISICAL_ENV = "dev"
DEFAULT_INFISICAL_PATH = "/ai-storage-triage"
EXPECTED_INFISICAL_KEYS = ("TRIAGE_LLM_API_KEY", "TRIAGE_LLM_BASE_URL")


def run_git(repo_root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def check_git(
    repo_root: Path, expected_branch: str | None, expected_head: str | None
) -> dict[str, object]:
    branch_proc = run_git(repo_root, "rev-parse", "--abbrev-ref", "HEAD")
    head_proc = run_git(repo_root, "rev-parse", "--short", "HEAD")
    full_head_proc = run_git(repo_root, "rev-parse", "HEAD")
    status_proc = run_git(
        repo_root, "status", "--porcelain", "--untracked-files=no"
    )

    branch = branch_proc.stdout.strip()
    head = head_proc.stdout.strip()
    full_head = full_head_proc.stdout.strip()
    dirty_lines = [
        line for line in status_proc.stdout.splitlines() if line.strip()
    ]

    branch_asserted = bool(expected_branch)
    head_asserted = bool(expected_head)

    branch_ok = branch_proc.returncode == 0
    if branch_asserted:
        branch_ok = branch_ok and branch == expected_branch

    head_ok = head_proc.returncode == 0 and full_head_proc.returncode == 0
    if head_asserted:
        expected = (expected_head or "").lower()
        head_ok = head_ok and (
            head.lower() == expected or full_head.lower().startswith(expected)
        )

    tracked_clean = status_proc.returncode == 0 and not dirty_lines

    return {
        "branch": branch,
        "expected_branch": expected_branch,
        "branch_asserted": branch_asserted,
        "branch_ok": branch_ok,
        "head": head,
        "expected_head": expected_head,
        "head_asserted": head_asserted,
        "head_ok": head_ok,
        "tracked_clean": tracked_clean,
        "dirty_tracked": len(dirty_lines),
        "ok": branch_ok and head_ok and tracked_clean,
    }


def check_py_compile(repo_root: Path) -> dict[str, object]:
    sources = sorted(repo_root.glob("triage_*.py"))
    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="triage-preflight-") as tmp:
        tmp_dir = Path(tmp)
        for index, source in enumerate(sources):
            try:
                py_compile.compile(
                    str(source),
                    cfile=str(tmp_dir / f"{index}_{source.stem}.pyc"),
                    doraise=True,
                )
            except py_compile.PyCompileError:
                failures.append(source.name)
            except OSError:
                failures.append(source.name)

    return {
        "files": len(sources),
        "failures": failures,
        "ok": bool(sources) and not failures,
    }


def check_database(
    repo_root: Path, db_path: Path, expected_sha256: str | None
) -> dict[str, object]:
    resolved = db_path if db_path.is_absolute() else repo_root / db_path
    digest = hashlib.sha256()
    try:
        with resolved.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        actual = digest.hexdigest().upper()
        size = resolved.stat().st_size
        error = None
    except OSError:
        actual = None
        size = None
        error = "unreadable"

    asserted = bool(expected_sha256)
    expected = expected_sha256.upper() if expected_sha256 else None
    matches = actual == expected if asserted else None
    if asserted:
        ok = error is None and bool(matches)
    else:
        # No assertion requested: a missing or unreadable inventory is not a failure.
        ok = error in (None, "unreadable")
    return {
        "path": str(db_path),
        "sha256": actual,
        "expected_sha256": expected,
        "asserted": asserted,
        "size_bytes": size,
        "unchanged": matches,
        "error": error,
        "ok": ok,
    }


def _resolve_infisical_binary(binary: str) -> str | None:
    return shutil.which(binary)


def _extract_key_names(payload: object) -> set[str]:
    names: set[str] = set()

    def visit(node: object) -> None:
        if isinstance(node, dict):
            for field in ("secretKey", "key", "name"):
                value = node.get(field)
                if isinstance(value, str) and value:
                    names.add(value)
            for container in ("secrets", "items", "data"):
                if container in node:
                    visit(node[container])
        elif isinstance(node, list):
            for item in node:
                visit(item)

    visit(payload)
    if not names and isinstance(payload, dict):
        for key, value in payload.items():
            if isinstance(key, str) and isinstance(value, (str, dict)):
                names.add(key)
    return names


def check_infisical(
    binary_name: str,
    project_id: str,
    environment: str,
    secret_path: str,
    expected_keys: tuple[str, ...] = EXPECTED_INFISICAL_KEYS,
) -> dict[str, object]:
    binary = _resolve_infisical_binary(binary_name)
    result: dict[str, object] = {
        "enabled": True,
        "project_id": project_id,
        "env": environment,
        "path": secret_path,
        "cli_found": bool(binary),
        "key_presence": {key: False for key in expected_keys},
        "error": None,
        "ok": False,
    }
    if not binary:
        result["error"] = "cli_not_found"
        return result

    command = [
        binary,
        "secrets-manager",
        "secrets",
        "get",
        "--projectId",
        project_id,
        "--env",
        environment,
        "--path",
        secret_path,
        "--output",
        "json",
        "--silent",
    ]
    try:
        proc = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired:
        result["error"] = "timeout"
        return result
    except OSError:
        result["error"] = "invoke_failed"
        return result

    if proc.returncode != 0:
        result["error"] = f"exit_{proc.returncode}"
        return result
    try:
        payload = json.loads(proc.stdout)
    except (ValueError, TypeError):
        result["error"] = "invalid_json"
        return result

    found_names = _extract_key_names(payload)
    presence = {key: key in found_names for key in expected_keys}
    for name in sorted(found_names - set(expected_keys)):
        presence[name] = True
    result["key_presence"] = presence
    result["ok"] = all(presence.get(key, False) for key in expected_keys)
    if not result["ok"]:
        result["error"] = "expected_key_missing"
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only custom-harness preflight: git baseline, py_compile, "
            "SQLite SHA-256 invariance, and optional Infisical key presence."
        )
    )
    parser.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parent.parent),
        help="Repository root (defaults to this script's parent repo).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON.")
    parser.add_argument(
        "--expected-branch",
        default=DEFAULT_EXPECTED_BRANCH,
        help="Optional branch name to assert (not asserted when omitted).",
    )
    parser.add_argument(
        "--expected-head",
        default=DEFAULT_EXPECTED_HEAD,
        help="Optional commit to assert (not asserted when omitted).",
    )
    parser.add_argument(
        "--db-path",
        default=".runtime/triage.sqlite3",
        help="SQLite inventory path relative to repo root unless absolute.",
    )
    parser.add_argument(
        "--expected-db-sha256",
        default=DEFAULT_EXPECTED_DB_SHA256,
        help=(
            "Optional SHA-256 the inventory must match (invariance check is "
            "skipped when omitted)."
        ),
    )
    parser.add_argument(
        "--infisical",
        action="store_true",
        help="Run optional Infisical key-presence check (booleans only).",
    )
    parser.add_argument("--infisical-bin", default="infisical")
    parser.add_argument(
        "--infisical-project-id",
        default=None,
        help=(
            "Infisical project id; required with --infisical. Falls back to the "
            "INFISICAL_PROJECT_ID environment variable."
        ),
    )
    parser.add_argument(
        "--infisical-env", default=DEFAULT_INFISICAL_ENV
    )
    parser.add_argument(
        "--infisical-path", default=DEFAULT_INFISICAL_PATH
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    repo_root = Path(args.repo_root).resolve()

    git_result = check_git(
        repo_root, args.expected_branch, args.expected_head
    )
    compile_result = check_py_compile(repo_root)
    db_result = check_database(
        repo_root, Path(args.db_path), args.expected_db_sha256
    )
    if args.infisical:
        project_id = args.infisical_project_id or os.environ.get(
            "INFISICAL_PROJECT_ID"
        )
        if not project_id:
            print(
                "error: --infisical requires --infisical-project-id or the "
                "INFISICAL_PROJECT_ID environment variable",
                file=sys.stderr,
            )
            return 2
        infisical_result = check_infisical(
            args.infisical_bin,
            project_id,
            args.infisical_env,
            args.infisical_path,
        )
    else:
        infisical_result = {"enabled": False, "ok": True}

    overall_ok = bool(
        git_result["ok"]
        and compile_result["ok"]
        and db_result["ok"]
        and infisical_result["ok"]
    )
    report = {
        "ok": overall_ok,
        "git": git_result,
        "py_compile": compile_result,
        "database": db_result,
        "infisical": infisical_result,
    }

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            "git: "
            f"branch={git_result['branch']} head={git_result['head']} "
            f"tracked_clean={git_result['tracked_clean']} "
            f"ok={git_result['ok']}"
        )
        print(
            "py_compile: "
            f"files={compile_result['files']} "
            f"failures={len(compile_result['failures'])} "
            f"ok={compile_result['ok']}"
        )
        print(
            "database: "
            f"sha256={db_result['sha256']} "
            f"unchanged={db_result['unchanged']} "
            f"ok={db_result['ok']}"
        )
        if infisical_result.get("enabled"):
            presence = infisical_result["key_presence"]
            key_text = " ".join(
                f"{key}={presence.get(key, False)}"
                for key in sorted(presence)
            )
            print(
                "infisical: "
                f"project_id={infisical_result['project_id']} "
                f"env={infisical_result['env']} "
                f"path={infisical_result['path']} "
                f"{key_text} ok={infisical_result['ok']}"
            )
        else:
            print("infisical: disabled")
        print(f"overall_ok={overall_ok}")

    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
