"""Create-only, link-safe output writer for ``triage-sidecar/1`` exports.

The sidecar export itself is a read-only projection.  This module owns the one
optional write an operator can request: ``export-sidecar --output <new-file>``.
It is deliberately separate from :mod:`triage_sidecar` so the projection logic
stays free of filesystem mutation concerns.

Safety contract:

* the target is validated through the shared guardrail component gate, which
  rejects protected ancestors and reparse points;
* the file is created with ``O_CREAT|O_EXCL`` (plus ``O_NOFOLLOW``/``O_CLOEXEC``
  where available), so an existing file, symlink, junction, or hardlink is never
  truncated or followed;
* the created handle is re-checked with ``os.fstat`` for regular-file shape and
  ``st_nlink == 1`` before any bytes are written;
* nothing else is ever touched on disk.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

import triage_guardrails as guardrails


def validate_output_path(
    output: str | Path,
    *,
    database_path: str | Path | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
) -> Path:
    """Validate a sidecar output path without creating anything.

    Output may be absolute or relative.  The triage database (and its WAL/SHM,
    journal, and lock companions), ``.env`` names, protected/secret-bearing
    locations (including configured policy extras), and already-existing paths
    are refused so an export can never overwrite inventory state, follow a
    link, or replace an operator file.
    """

    raw = guardrails.validate_path_form(output)
    path = Path(os.path.abspath(os.path.expanduser(raw)))
    name = path.name.casefold()
    if name == ".env" or name.startswith(".env."):
        raise ValueError("refusing to write a sidecar to a .env file")
    if database_path is not None:
        try:
            raw_database = guardrails.normalize_path(database_path)
            resolved_database = guardrails.normalize_path(
                Path(database_path).expanduser().resolve()
            )
            bases = {raw_database, resolved_database}
            companions = {
                base + suffix
                for base in bases
                for suffix in ("", "-wal", "-shm", "-journal", ".lock")
            }
            normalized_output = guardrails.normalize_path(path)
            same = normalized_output in companions
        except (TypeError, ValueError, OSError):
            same = False
        if same:
            raise ValueError("output path must not overwrite the triage database")
    blocked, reason = guardrails.is_protected_path(path, policy=policy)
    if blocked:
        raise ValueError(
            "refusing to write a sidecar to a protected path: "
            + guardrails.redact_text(reason)
        )
    if os.path.lexists(path):
        raise FileExistsError(
            "refusing to overwrite an existing sidecar output; choose a new path"
        )
    return path


def write_sidecar_output(
    output: str | Path,
    rendered: str,
    *,
    database_path: str | Path | None = None,
    policy: guardrails.GuardrailPolicy | None = None,
) -> Path:
    """Create a brand-new sidecar file without following links or hardlinks.

    The final path is validated through the shared guardrail component gate
    (which rejects protected ancestors and reparse points) and then created
    with ``O_CREAT|O_EXCL`` so an existing file, symlink, junction, or hardlink
    is never truncated or followed.  The created handle is re-checked with
    ``os.fstat`` before any bytes are written.
    """

    target = validate_output_path(
        output, database_path=database_path, policy=policy
    )
    guarded = guardrails.check_guarded_path(
        target, policy=policy, allow_missing=True
    )
    if not guarded.safe:
        raise ValueError(
            "refusing to write sidecar: "
            + guardrails.redact_text(guarded.reason)
        )
    if guarded.exists:
        raise FileExistsError(
            "refusing to overwrite an existing sidecar output; choose a new path"
        )
    parent = target.parent
    if not parent.is_dir() or guardrails.is_reparse_point(parent):
        raise ValueError(
            "refusing to write sidecar: parent directory is missing or unsafe"
        )

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    descriptor = -1
    try:
        descriptor = os.open(str(target), flags, 0o600)
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("refusing to write sidecar: output is not a file")
        if getattr(info, "st_nlink", 1) != 1:
            raise ValueError(
                "refusing to write sidecar: output is a hardlinked file"
            )
        with os.fdopen(
            descriptor, "w", encoding="utf-8", newline="\n"
        ) as handle:
            descriptor = -1
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    return target


__all__ = ["validate_output_path", "write_sidecar_output"]
