"""Atomic quarantine move/copy verification and guarded filesystem primitives."""

from __future__ import annotations

import errno
import hashlib
import os
import shutil
import stat
import uuid

import triage_guardrails as guardrails

from triage_executor_models import (
    COPY_CHUNK_BYTES,
    _PARTIAL_PREFIX,
    FileIdentity,
    MutationVerificationError,
    executor_facade,
)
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


def _sha256_fd(fd: int) -> str:
    digest = hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        chunk = os.read(fd, COPY_CHUNK_BYTES)
        if not chunk:
            break
        digest.update(chunk)
    return digest.hexdigest()


def _require_regular_identity(info: os.stat_result) -> None:
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise OSError("path is not a regular file")
    attributes = getattr(info, "st_file_attributes", 0)
    if attributes & guardrails.FILE_ATTRIBUTE_REPARSE_POINT:
        raise OSError("path is not a regular file")


def _identity_stat_key(info: os.stat_result) -> tuple[int, int, int, int]:
    return (
        int(info.st_dev),
        int(info.st_ino),
        int(info.st_size),
        int(info.st_mtime_ns),
    )


def _capture_file_identity(
    path: str,
    *,
    expected_size: int | None = None,
    expected_sha256: str | None = None,
) -> FileIdentity:
    """Capture a non-following handle-backed identity and SHA-256 snapshot.

    The path is lstat'ed before and after opening, the opened handle is fstat'ed,
    and all three device/inode/size/mtime views must agree before and after the
    handle is hashed.  This prevents following a reparse point or hashing a
    different object than the non-following path entry.
    """

    try:
        lstat_before = os.lstat(path)
        _require_regular_identity(lstat_before)
    except OSError as error:
        raise OSError("file identity is unavailable") from error

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise OSError("file could not be opened for identity verification") from error
    try:
        try:
            info = os.fstat(fd)
            _require_regular_identity(info)
            lstat_after = os.lstat(path)
            _require_regular_identity(lstat_after)
        except OSError as error:
            raise OSError("file identity could not be inspected") from error
        if not (
            _identity_stat_key(lstat_before)
            == _identity_stat_key(info)
            == _identity_stat_key(lstat_after)
        ):
            raise OSError("file identity changed while opening")

        try:
            digest = _sha256_fd(fd)
            final_info = os.fstat(fd)
            final_lstat = os.lstat(path)
        except OSError as error:
            raise OSError("file content could not be hashed for identity verification") from error
        if not (
            _identity_stat_key(info)
            == _identity_stat_key(final_info)
            == _identity_stat_key(final_lstat)
        ):
            raise OSError("file identity changed while hashing")
    finally:
        os.close(fd)

    if expected_size is not None and int(info.st_size) != int(expected_size):
        raise OSError("file size does not match expected identity")
    if expected_sha256 is not None:
        expected_text = str(expected_sha256).strip().lower()
        if digest.lower() != expected_text:
            raise OSError("file hash does not match expected identity")
    return FileIdentity(
        path=path,
        device=int(info.st_dev),
        inode=int(info.st_ino),
        size=int(info.st_size),
        mtime=float(info.st_mtime),
        mtime_ns=int(info.st_mtime_ns),
        sha256=digest,
    )


def _identity_mismatch(
    expected: FileIdentity,
    actual: FileIdentity,
    *,
    require_same_location: bool,
) -> tuple[str, str] | None:
    if require_same_location and (
        int(expected.device) != int(actual.device)
        or int(expected.inode) != int(actual.inode)
    ):
        return "identity_mismatch", "device/inode differs"
    if int(expected.size) != int(actual.size):
        return "size_mismatch", "size differs"
    if expected.sha256.lower() != actual.sha256.lower():
        return "hash_mismatch", "SHA-256 differs"
    if int(expected.mtime_ns) != int(actual.mtime_ns):
        return "mtime_mismatch", "mtime differs"
    return None


def _verify_matching_identity(
    path: str,
    expected: FileIdentity,
    *,
    require_same_location: bool,
    label: str,
) -> FileIdentity:
    try:
        current = _capture_file_identity(path)
    except OSError as error:
        raise MutationVerificationError(
            f"{label} could not be verified: {error}"
        ) from error
    mismatch = _identity_mismatch(
        expected,
        current,
        require_same_location=require_same_location,
    )
    if mismatch is not None:
        code, detail = mismatch
        raise MutationVerificationError(
            f"{label} does not match the verified source ({code}): {detail}"
        )
    return current


def _revalidate_file_identity(
    path: str,
    expected: FileIdentity,
    *,
    label: str = "file",
) -> FileIdentity:
    """Revalidate expected handle identity immediately before mutation.

    Python's stdlib has no handle-relative rename/delete primitive on every
    supported platform, so the path is rechecked after the durable journal
    write and immediately before the path-based OS call.  Closing the
    verification handle before that call leaves a narrow residual TOCTOU
    window; this is the smallest interval available without a new deletion
    primitive.
    """

    try:
        current = _capture_file_identity(path)
    except OSError as error:
        raise MutationVerificationError(
            f"{label} could not be verified immediately before mutation: {error}"
        ) from error
    mismatch = _identity_mismatch(
        expected,
        current,
        require_same_location=True,
    )
    if mismatch is not None:
        code, detail = mismatch
        raise MutationVerificationError(
            f"{label} changed immediately before mutation ({code}): {detail}"
        )
    return current


def _verify_destination_identity(
    destination: str,
    expected: FileIdentity,
    *,
    require_same_location: bool,
    label: str = "destination",
) -> FileIdentity:
    """Verify destination identity/hash immediately after a mutation."""

    try:
        current = _capture_file_identity(destination)
    except OSError as error:
        raise MutationVerificationError(
            f"{label} could not be verified immediately after mutation: {error}",
            conflict_state="destination_verification_failed",
        ) from error
    mismatch = _identity_mismatch(
        expected,
        current,
        require_same_location=require_same_location,
    )
    if mismatch is not None:
        code, detail = mismatch
        raise MutationVerificationError(
            f"{label} changed immediately after mutation ({code}): {detail}",
            conflict_state=code,
        )
    return current


def _delete_file(
    path: str,
    *,
    expected_identity: FileIdentity | None = None,
) -> None:
    """Delete one already-verified path (quarantine purge or temp cleanup only).

    When ``expected_identity`` is supplied, the path is revalidated by handle
    immediately before ``os.remove``.  The residual close-to-remove TOCTOU
    window is documented on :func:`_revalidate_file_identity`.
    """

    if expected_identity is not None:
        _revalidate_file_identity(path, expected_identity, label="delete target")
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
    source: str,
    destination: str,
    *,
    temp_path: str | None = None,
    expected_identity: FileIdentity | None = None,
) -> None:
    """Cross-volume move: copy, verify, rename, verify, then remove source."""

    destination_dir = _absolute(os.path.dirname(destination))
    partial = _absolute(temp_path) if temp_path is not None else _new_partial_path(destination)
    if (
        _absolute(os.path.dirname(partial)) != destination_dir
        or not os.path.basename(partial).startswith(_PARTIAL_PREFIX)
    ):
        raise OSError("invalid temporary copy path")
    if os.path.lexists(partial):
        raise FileExistsError(f"temporary copy path already exists: {partial}")
    expected = (
        expected_identity
        if expected_identity is not None
        else _capture_file_identity(source)
    )
    _revalidate_file_identity(source, expected, label="copy source")

    try:
        shutil.copy2(source, partial)
        _verify_matching_identity(
            partial,
            expected,
            require_same_location=False,
            label="temporary copy",
        )
        _revalidate_file_identity(source, expected, label="copy source before rename")
        if os.path.lexists(destination):
            raise FileExistsError(f"destination already exists: {destination}")
        os.replace(partial, destination)
    except BaseException:
        _discard_partial(partial)
        raise

    _verify_destination_identity(
        destination,
        expected,
        require_same_location=False,
        label="copied destination",
    )
    try:
        _revalidate_file_identity(
            source, expected, label="copy source before removal"
        )
    except MutationVerificationError as error:
        raise MutationVerificationError(
            str(error),
            conflict_state="source_changed_before_remove",
        ) from error

    try:
        executor_facade()._delete_file(source, expected_identity=expected)
    except MutationVerificationError as error:
        # The source was replaced after the verified copy was renamed into
        # place.  Leave both files for operator reconciliation; never delete
        # the only copy of the original content or the replacement.
        raise MutationVerificationError(
            str(error),
            conflict_state="source_changed_before_remove",
        ) from error
    except BaseException as error:
        # If deletion failed while both objects still match the verified
        # identity, undo the copy so no duplicate is left behind.  If either
        # object changed, leave both untouched for reconciliation.
        try:
            _revalidate_file_identity(
                source, expected, label="copy source after failed removal"
            )
        except MutationVerificationError as verify_error:
            raise MutationVerificationError(
                str(verify_error),
                conflict_state="source_changed_before_remove",
            ) from error
        try:
            _verify_destination_identity(
                destination,
                expected,
                require_same_location=False,
                label="copied destination before cleanup",
            )
        except MutationVerificationError as verify_error:
            raise verify_error from error
        try:
            executor_facade()._delete_file(destination, expected_identity=expected)
        except BaseException:
            pass
        raise


def _atomic_move(
    source: str,
    destination: str,
    *,
    temp_path: str | None = None,
    expected_identity: FileIdentity | None = None,
) -> str:
    """Move ``source`` to ``destination``; return ``"rename"`` or ``"copy"``.

    The source is revalidated by handle immediately before ``os.replace``; the
    same narrow residual close-to-replace window documented on
    :func:`_revalidate_file_identity` applies.
    """

    if os.path.lexists(destination):
        raise FileExistsError(f"destination already exists: {destination}")
    expected = (
        expected_identity
        if expected_identity is not None
        else _capture_file_identity(source)
    )

    if executor_facade()._same_device(source, os.path.dirname(destination)):
        _revalidate_file_identity(source, expected, label="move source")
        if os.path.lexists(destination):
            raise FileExistsError(f"destination already exists: {destination}")
        try:
            os.replace(source, destination)
        except OSError as error:
            if error.errno != errno.EXDEV:
                raise
            _copy_verify_then_remove(
                source,
                destination,
                temp_path=temp_path,
                expected_identity=expected,
            )
        else:
            if not os.path.exists(destination):
                raise OSError("quarantine move did not produce the destination file")
            return "rename"
        if not os.path.exists(destination):
            raise OSError("quarantine copy did not produce the destination file")
        return "copy"

    _copy_verify_then_remove(
        source,
        destination,
        temp_path=temp_path,
        expected_identity=expected,
    )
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
