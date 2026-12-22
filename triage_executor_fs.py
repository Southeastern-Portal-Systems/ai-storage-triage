"""Atomic quarantine move/copy verification and guarded filesystem primitives."""

from __future__ import annotations

import errno
import hashlib
import os
import shutil
import uuid

import triage_guardrails as guardrails

from triage_executor_models import COPY_CHUNK_BYTES, _PARTIAL_PREFIX, executor_facade
from triage_executor_paths import _absolute, _is_within

def _same_device(first: str, second: str) -> bool:
    try:
        first_device = os.stat(first, follow_symlinks=False).st_dev
        second_device = os.stat(second, follow_symlinks=False).st_dev
    except OSError:
        return False
    return first_device == second_device

def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(COPY_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()

def _delete_file(path: str) -> None:
    """Delete one already-verified path (quarantine purge or temp cleanup only)."""

    try:
        os.remove(path)
    except FileNotFoundError:
        return

def _discard_partial(path: str) -> None:
    if _PARTIAL_PREFIX in os.path.basename(path):
        executor_facade()._delete_file(path)

def _new_partial_path(destination: str) -> str:
    """Return a unique temporary sibling path for a cross-volume copy."""

    return os.path.join(
        os.path.dirname(destination),
        f"{_PARTIAL_PREFIX}{os.path.basename(destination)}-{uuid.uuid4().hex}",
    )

def _copy_verify_then_remove(
    source: str, destination: str, *, temp_path: str | None = None
) -> None:
    """Cross-volume move: copy, verify size + SHA-256, rename, then remove source."""

    destination_dir = _absolute(os.path.dirname(destination))
    partial = _absolute(temp_path) if temp_path is not None else _new_partial_path(destination)
    if (
        _absolute(os.path.dirname(partial)) != destination_dir
        or not os.path.basename(partial).startswith(_PARTIAL_PREFIX)
    ):
        raise OSError("invalid temporary copy path")
    if os.path.lexists(partial):
        raise FileExistsError(f"temporary copy path already exists: {partial}")
    try:
        shutil.copy2(source, partial)
        source_size = os.path.getsize(source)
        if os.path.getsize(partial) != source_size:
            raise OSError("quarantine copy size verification failed")
        if executor_facade()._sha256(source) != executor_facade()._sha256(partial):
            raise OSError("quarantine copy hash verification failed")
        os.replace(partial, destination)
    except BaseException:
        _discard_partial(partial)
        raise

    try:
        executor_facade()._delete_file(source)
    except BaseException:
        # The verified copy is in place but the source could not be removed; undo
        # the copy so the file is never duplicated or lost.
        executor_facade()._delete_file(destination)
        raise

def _atomic_move(
    source: str, destination: str, *, temp_path: str | None = None
) -> str:
    """Move ``source`` to ``destination``; return ``"rename"`` or ``"copy"``."""

    if os.path.lexists(destination):
        raise FileExistsError(f"destination already exists: {destination}")

    if executor_facade()._same_device(source, os.path.dirname(destination)):
        try:
            os.replace(source, destination)
        except OSError as error:
            if error.errno != errno.EXDEV:
                raise
            _copy_verify_then_remove(source, destination, temp_path=temp_path)
        else:
            if not os.path.exists(destination):
                raise OSError("quarantine move did not produce the destination file")
            return "rename"
        if not os.path.exists(destination):
            raise OSError("quarantine copy did not produce the destination file")
        return "copy"

    _copy_verify_then_remove(source, destination, temp_path=temp_path)
    if not os.path.exists(destination):
        raise OSError("quarantine copy did not produce the destination file")
    return "copy"

def _prune_empty_parents(start: str, stop: str | None) -> None:
    """Remove empty directories below ``stop`` using ``os.rmdir`` only."""

    if not stop:
        return
    current = _absolute(start)
    anchor = _absolute(stop)
    while _is_within(current, anchor) and guardrails.normalize_path(
        current
    ) != guardrails.normalize_path(anchor):
        try:
            os.rmdir(current)
        except OSError:
            break
        current = os.path.dirname(current)
