"""Safety guardrails for the AI storage triage engine.

This module is deliberately dependency-free.  Path matching, redaction, and the
component-wise guardrail contract are read-only; :func:`create_guarded_directory`
is the only helper that creates filesystem entries (validated directories only).
Nothing here moves or deletes files, and secret-bearing files are never opened.
Every scanner, dossier builder, and quarantine executor must route path decisions
through these helpers so an LLM verdict or database row can never bypass a
filesystem guardrail.

Key rules:

* Paths are normalized without resolving symlinks/junctions.
* A hard deny-list protects OS directories, VCS/SSH metadata, browser profiles,
  cloud-sync roots, and secret-bearing files; config can add protection but never
  remove the immutable hardcoded floor.
* Reparse points (junctions/symlinks) are detected with ``os.lstat`` and are never
  followed, including ancestor links.
* Cloud placeholders are detected from Windows file attributes and are never read.
* Text leaving the process is redacted with :func:`redact_text`.
"""

from __future__ import annotations

import copy
import fnmatch
import json
import math
import ntpath
import os
import posixpath
import re
import stat
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

import triage_platform

# --------------------------------------------------------------------------- #
# Windows file attributes (kept local so the module imports on any platform)
# --------------------------------------------------------------------------- #

FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000

CLOUD_PLACEHOLDER_ATTRIBUTES = (
    FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_RECALL_ON_OPEN
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)

REDACTED = "[REDACTED]"
REDACTED_ENV_FILE = "[REDACTED_ENV_FILE]"
QUARANTINE_MIN_CONFIDENCE_FLOOR = 0.90

# AI-only quarantine approval gates.  Folder targets and high-risk personal
# media/document files must never be auto-quarantined from an LLM verdict alone;
# a persisted LLM verdict is downgraded to review and the executor refuses a
# forged quarantine row unless an operator explicitly approved it.
AI_APPROVAL_REQUIRED_TARGET_TYPES: frozenset[str] = frozenset({"folder"})
HIGH_RISK_AI_QUARANTINE_CATEGORIES: frozenset[str] = frozenset({"personal_archive"})
HIGH_RISK_AI_QUARANTINE_EXTENSIONS: frozenset[str] = frozenset(
    {
        # Images and camera/design media
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".bmp",
        ".tif",
        ".tiff",
        ".webp",
        ".heic",
        ".heif",
        ".avif",
        ".raw",
        ".cr2",
        ".cr3",
        ".nef",
        ".arw",
        ".dng",
        ".orf",
        ".rw2",
        ".raf",
        ".psd",
        ".ai",
        # Audio and video
        ".mp3",
        ".wav",
        ".flac",
        ".aac",
        ".m4a",
        ".ogg",
        ".wma",
        ".aiff",
        ".mp4",
        ".mov",
        ".avi",
        ".mkv",
        ".wmv",
        ".m4v",
        ".mpg",
        ".mpeg",
        ".webm",
        ".3gp",
        ".mts",
        ".m2ts",
        # Personal/unique documents
        ".pdf",
        ".doc",
        ".docx",
        ".odt",
        ".rtf",
        ".xls",
        ".xlsx",
        ".ods",
        ".ppt",
        ".pptx",
        ".odp",
        ".epub",
        ".mobi",
        ".pages",
        ".numbers",
        ".key",
    }
)


def ai_quarantine_requires_operator_approval(
    *,
    decision_source: object,
    target_type: object,
    category: object,
    filename: object,
) -> str | None:
    """Return a refusal reason for AI-only quarantine, or ``None`` if allowed.

    Rule and operator decisions keep their existing behavior.  For ``llm``
    decisions, folder targets, high-risk categories, and high-risk
    media/document extensions require explicit operator approval.
    """

    if str(decision_source or "").strip().casefold() != "llm":
        return None
    target = str(target_type or "").strip().casefold()
    if target in AI_APPROVAL_REQUIRED_TARGET_TYPES:
        return "AI-only folder quarantine requires explicit operator approval"
    category_text = str(category or "").strip().casefold()
    if category_text in HIGH_RISK_AI_QUARANTINE_CATEGORIES:
        return (
            "AI-only quarantine of high-risk personal media/document category "
            f"'{category_text}' requires explicit operator approval"
        )
    name = os.path.basename(str(filename or "").strip())
    extension = os.path.splitext(name)[1].casefold()
    if extension in HIGH_RISK_AI_QUARANTINE_EXTENSIONS:
        return (
            "AI-only quarantine of high-risk personal media/document type "
            f"'{extension}' requires explicit operator approval"
        )
    return None

# --------------------------------------------------------------------------- #
# Deny-list definitions
# --------------------------------------------------------------------------- #

# Root-level directories that belong to the OS, never to user data.
_ROOT_DENY_DIRECTORIES: tuple[tuple[str, str], ...] = (
    ("windows", "Windows system directory"),
    ("program files", "Program Files system directory"),
    ("program files (x86)", "Program Files (x86) system directory"),
    ("programdata", "ProgramData system directory"),
    ("recovery", "Windows Recovery directory"),
    ("perflogs", "Windows performance logs directory"),
    ("$recycle.bin", "Recycle Bin"),
    ("system volume information", "System Volume Information"),
)

# Components that are never traversed, regardless of their parent drive.
_COMPONENT_DENY: tuple[tuple[str, str], ...] = (
    ("$recycle.bin", "Recycle Bin"),
    ("system volume information", "System Volume Information"),
    ("appdata", "AppData profile data"),
    ("windows", "Windows system directory"),
    (".git", "Git metadata"),
    (".ssh", "SSH credentials"),
    ("ntuser.dat", "Windows user registry hive"),
    ("ntuser.ini", "Windows user registry settings"),
    ("pagefile.sys", "Windows page file"),
    ("hiberfil.sys", "Windows hibernation file"),
    ("swapfile.sys", "Windows swap file"),
)

# Whole-directory cloud-sync roots.  Files with cloud placeholder attributes are
# additionally blocked by :func:`is_cloud_placeholder`.
_CLOUD_SYNC_ROOTS: frozenset[str] = frozenset(
    {"onedrive", "dropbox", "google drive", "icloud drive"}
)

# Browser profile directories (matched as consecutive path components).
_BROWSER_SUBPATHS: tuple[tuple[tuple[str, ...], str], ...] = (
    (("google", "chrome", "user data"), "Chrome browser profile"),
    (("microsoft", "edge", "user data"), "Edge browser profile"),
    (("mozilla", "firefox", "profiles"), "Firefox browser profile"),
    (("bravesoftware", "brave-browser", "user data"), "Brave browser profile"),
    (("opera software", "opera stable"), "Opera browser profile"),
    (("vivaldi", "user data"), "Vivaldi browser profile"),
)

_SECRET_FILE_NAMES: frozenset[str] = frozenset(
    {
        ".env",
        ".envrc",
        ".netrc",
        ".npmrc",
        ".git-credentials",
        ".pgpass",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "credentials",
        "credentials.json",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
    }
)
_SECRET_FILE_SUFFIXES: tuple[str, ...] = (".pem", ".key", ".pfx", ".p12", ".ppk")
_SECRET_PATH_TAILS: tuple[tuple[str, ...], ...] = (
    (".aws", "credentials"),
    (".aws", "config"),
    (".kube", "config"),
    (".docker", "config.json"),
)

# Minimum patterns that config ``deny_list.secret_files`` must retain.  Config may
# add stricter patterns, but it can never remove the hardcoded floor.
SECRET_FILE_FLOOR: tuple[str, ...] = (
    ".env",
    ".env.*",
    ".envrc",
    ".netrc",
    ".npmrc",
    ".git-credentials",
    ".pgpass",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "credentials",
    "credentials.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    ".aws/credentials",
    ".aws/config",
    ".kube/config",
    ".docker/config.json",
    "*.pem",
    "*.key",
    "*.pfx",
    "*.p12",
    "*.ppk",
)

# Hardcoded floors for the additive config deny-list arrays.  Config may extend
# these arrays with stricter entries, but it can never remove an entry in a floor.
ROOT_DIRECTORY_FLOOR: tuple[str, ...] = tuple(
    component for component, _label in _ROOT_DENY_DIRECTORIES
)
COMPONENT_FLOOR: tuple[str, ...] = tuple(
    component for component, _label in _COMPONENT_DENY
)
CLOUD_SYNC_ROOT_FLOOR: tuple[str, ...] = tuple(sorted(_CLOUD_SYNC_ROOTS))

_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{index}" for index in range(1, 10)),
        *(f"LPT{index}" for index in range(1, 10)),
    }
)
_INVALID_PATH_CHARS: frozenset[str] = frozenset(
    {"\x00", "<", ">", ":", '"', "/", "\\", "|", "?", "*"}
)
_INVALID_SECRET_PATTERN_CHARS: frozenset[str] = frozenset(
    {"\x00", "<", ">", ":", '"', "|"}
)

# Config keys that must never contain a plaintext secret value.
_PLAINTEXT_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "access_key",
        "secret",
        "secret_key",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "private_key",
        "token",
        "auth_token",
        "bearer_token",
    }
)
_SECRET_REFERENCE_PREFIXES: tuple[str, ...] = (
    "${",
    "infisical:",
    "secret://",
    "@secret:",
)


class ConfigError(ValueError):
    """Raised when ``triage.config.json`` violates the safety contract."""


# --------------------------------------------------------------------------- #
# Path normalization and matching
# --------------------------------------------------------------------------- #


def normalize_path(path: str | os.PathLike[str]) -> str:
    """Return a case-folded absolute path without resolving links.

    ``os.path.abspath`` and ``os.path.normpath`` only manipulate the string; they
    do not call ``stat`` and therefore never follow a junction or symlink.
    """

    raw = os.fspath(path)
    if not raw:
        raise ValueError("path must not be empty")
    expanded = os.path.expanduser(raw)
    normalized = os.path.normcase(os.path.normpath(os.path.abspath(expanded)))
    if os.name != "nt" and normalized.startswith("//"):
        # POSIX keeps exactly two leading slashes through ``normpath``, but the
        # kernel treats any leading run as the root.  Collapse it here so
        # ``//srv/vault`` matches the ``/srv/vault`` deny prefix exactly as the
        # foreign replayer (which splits and rejoins components) already does.
        normalized = "/" + normalized.lstrip("/")
    return normalized


def validate_path_component(component: str) -> str:
    """Validate one untrusted path component without touching the filesystem."""

    if not isinstance(component, str):
        raise ValueError("path component must be a string")
    if not component or component in (".", ".."):
        raise ValueError("path contains an empty or traversal component")
    if any(char in _INVALID_PATH_CHARS for char in component):
        raise ValueError("path component contains invalid characters")
    if component.endswith((".", " ")):
        raise ValueError("path component must not end with a dot or space")
    stem = component.split(".", 1)[0].rstrip(" .").upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        raise ValueError("path component is a Windows reserved device name")
    return component


def validate_path_form(
    path: str | os.PathLike[str], *, require_absolute: bool = False
) -> str:
    """Validate an untrusted path string without touching the filesystem.

    Rejects NULs, device namespace/extended path forms, drive-relative forms,
    alternate-data-stream colons (``file.txt:stream``, ``::$DATA``), empty or
    traversal components, trailing dots or spaces, and Windows reserved device
    names.  Drive/UNC prefixes are separated before component validation and the
    check never opens, stats, or resolves a link.
    """

    try:
        raw = os.fspath(path)
    except TypeError as error:
        raise ValueError("path must be a non-empty string") from error
    if not isinstance(raw, str) or not raw:
        raise ValueError("path must be a non-empty string")
    if "\x00" in raw:
        raise ValueError("path must not contain NUL")
    if re.match(r"^[\\/]{2}[?.][\\/]", raw):
        raise ValueError("device namespace path forms are not allowed")

    # A colon is legal only as the drive-letter separator (``C:\...``); every
    # other colon is an alternate data stream or extra drive qualifier.
    if ":" in raw:
        if not (
            len(raw) >= 2
            and raw[0].isalpha()
            and raw[1] == ":"
            and ":" not in raw[2:]
        ):
            raise ValueError(
                "alternate data streams or extra drive colons are not allowed"
            )

    drive, tail = os.path.splitdrive(raw)
    if drive and not os.path.isabs(raw):
        raise ValueError("drive-relative path forms are not allowed")
    if require_absolute and not os.path.isabs(raw):
        raise ValueError("path must be absolute")

    if re.match(r"^[\\/]{2}", raw):
        # UNC paths: validate the server and share as components too.
        components_source = raw.lstrip("\\/")
    else:
        components_source = tail if drive else raw
    for component in re.split(r"[\\/]+", components_source):
        if component:
            validate_path_component(component)
    return raw


def _windows_get_long_path_name(path: str) -> str:
    """Return the long form of an existing Windows path via GetLongPathNameW.

    Kept as a small, mockable OS adapter.  Any failure (missing path, API error,
    or non-Windows host) returns ``path`` unchanged; callers must check for
    reparse points before invoking this adapter.
    """

    if os.name != "nt":
        return path
    try:
        import ctypes
        from ctypes import wintypes

        get_long_path_name = ctypes.WinDLL(
            "kernel32", use_last_error=True
        ).GetLongPathNameW
        get_long_path_name.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            wintypes.DWORD,
        ]
        get_long_path_name.restype = wintypes.DWORD
    except (AttributeError, ImportError, OSError):
        return path

    try:
        size = max(260, len(path) + 1)
        while True:
            buffer = ctypes.create_unicode_buffer(size)
            required = get_long_path_name(path, buffer, size)
            if required == 0:
                return path
            if required < size:
                return buffer.value
            size = required + 1
    except (OSError, ValueError):
        return path


def _has_short_name_component(normalized: str) -> bool:
    return re.search(r"~\d", normalized) is not None


def _call_long_path_resolver(
    resolver: Callable[[str], str], path: str
) -> str | None:
    try:
        resolved = resolver(path)
    except (OSError, ValueError):
        return None
    if not isinstance(resolved, str) or not resolved:
        return None
    try:
        validate_path_form(resolved, require_absolute=True)
    except (TypeError, ValueError):
        return None
    normalized = normalize_path(resolved)
    return normalized if normalized != normalize_path(path) else None


def _existing_prefixes_without_reparse(
    normalized: str,
) -> list[str] | None:
    """Return existing prefixes, or ``None`` if any is a reparse point/error."""

    existing: list[str] = []
    for prefix in _path_prefixes(normalized):
        try:
            info = os.lstat(prefix)
        except FileNotFoundError:
            break
        except OSError:
            return None
        if _stat_is_reparse(info):
            return None
        existing.append(prefix)
    return existing


def canonicalize_policy_path(
    path: str | os.PathLike[str],
    *,
    resolver: Callable[[str], str] | None = None,
) -> str:
    """Return a validated, policy-canonicalized path for deny-list matching.

    ``normalize_path`` remains purely string-based and non-following.  This helper
    adds Windows 8.3 short-name expansion through the mockable
    :func:`_windows_get_long_path_name` adapter (or an injected ``resolver``),
    normalizes case and drive/UNC separators, and is safe to call on untrusted
    paths.  Reparse points are detected with ``os.lstat`` before the adapter is
    ever invoked; if any existing prefix is a reparse point, the normalized path
    is returned unchanged so the component gate can reject it without resolving
    the link.  Invalid path forms raise :class:`ValueError`.
    """

    raw = validate_path_form(path)
    normalized = normalize_path(raw)
    adapter = resolver
    if adapter is None:
        if os.name != "nt":
            return normalized
        adapter = _windows_get_long_path_name
    if not _has_short_name_component(normalized):
        return normalized

    existing = _existing_prefixes_without_reparse(normalized)
    if existing is None:
        return normalized

    resolved = _call_long_path_resolver(adapter, normalized)
    if resolved is not None:
        return resolved

    target = Path(normalized)
    for prefix in reversed(existing):
        candidate = _call_long_path_resolver(adapter, prefix)
        if candidate is None:
            continue
        try:
            remainder = target.relative_to(Path(prefix))
        except ValueError:
            continue
        return normalize_path(str(Path(candidate) / remainder))
    return normalized


def normalize_secret_pattern(pattern: str) -> str:
    """Normalize and validate one additive ``deny_list.secret_files`` pattern."""

    if not isinstance(pattern, str):
        raise ValueError("secret pattern must be a string")
    stripped = pattern.strip()
    if not stripped:
        raise ValueError("secret pattern must not be empty")
    if any(char in _INVALID_SECRET_PATTERN_CHARS for char in stripped):
        raise ValueError("secret pattern contains invalid characters")
    if re.match(r"^[A-Za-z]:", stripped):
        raise ValueError("secret pattern must not be drive-qualified")
    normalized = stripped.replace("\\", "/").casefold()
    if normalized.startswith("/"):
        raise ValueError("secret pattern must be relative")
    components = normalized.split("/")
    for component in components:
        if not component or component in (".", ".."):
            raise ValueError("secret pattern contains an empty or traversal component")
        if component.endswith((".", " ")):
            raise ValueError("secret pattern component must not end with a dot or space")
    return "/".join(components)


def _validate_extra_deny_paths(
    entries: Iterable[str | os.PathLike[str]] | None,
    kind: str | None = None,
) -> tuple[str, ...]:
    if not entries:
        return ()
    if isinstance(entries, (str, bytes, os.PathLike)):
        raise ValueError("extra deny paths must be an iterable of paths")
    normalized: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        if kind is None or kind == triage_platform.platform_kind():
            canonical = normalize_path(validate_path_form(entry, require_absolute=True))
        else:
            canonical = _normalize_foreign(entry, kind)
        if canonical not in seen:
            seen.add(canonical)
            normalized.append(canonical)
    return tuple(normalized)


def _validate_named_components(entries: Iterable[str]) -> tuple[str, ...]:
    if isinstance(entries, (str, bytes, os.PathLike)):
        raise ValueError("deny-list components must be an iterable of strings")
    normalized: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, str):
            raise ValueError("deny-list component must be a string")
        component = entry.strip()
        validate_path_component(component)
        if any(separator in component for separator in ("/", "\\")):
            raise ValueError("deny-list component must be one path component")
        folded = component.casefold()
        if folded not in seen:
            seen.add(folded)
            normalized.append(component)
    return tuple(normalized)


def _validate_secret_patterns(entries: Iterable[str]) -> tuple[str, ...]:
    if isinstance(entries, (str, bytes, os.PathLike)):
        raise ValueError("secret patterns must be an iterable of strings")
    normalized: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        pattern = normalize_secret_pattern(entry)
        if pattern not in seen:
            seen.add(pattern)
            normalized.append(pattern)
    return tuple(normalized)


@dataclass(frozen=True)
class GuardrailFloor:
    """Immutable hardcoded protection floor; config can never weaken it."""

    root_directories: tuple[tuple[str, str], ...] = _ROOT_DENY_DIRECTORIES
    components: tuple[tuple[str, str], ...] = _COMPONENT_DENY
    cloud_sync_roots: frozenset[str] = _CLOUD_SYNC_ROOTS
    browser_subpaths: tuple[tuple[tuple[str, ...], str], ...] = _BROWSER_SUBPATHS
    secret_file_names: frozenset[str] = _SECRET_FILE_NAMES
    secret_file_suffixes: tuple[str, ...] = _SECRET_FILE_SUFFIXES
    secret_path_tails: tuple[tuple[str, ...], ...] = _SECRET_PATH_TAILS
    secret_file_patterns: tuple[str, ...] = SECRET_FILE_FLOOR


HARDCODED_FLOOR = GuardrailFloor()


@dataclass(frozen=True)
class GuardrailPolicy:
    """Validated additive policy extras, kept separate from the immutable floor."""

    extra_deny: tuple[str, ...] = ()
    extra_components: tuple[str, ...] = ()
    extra_root_directories: tuple[str, ...] = ()
    extra_cloud_sync_roots: tuple[str, ...] = ()
    extra_secret_patterns: tuple[str, ...] = ()
    platform_kind: str | None = None

    def __post_init__(self) -> None:
        if self.platform_kind is not None:
            triage_platform.get_profile(self.platform_kind)
        object.__setattr__(
            self,
            "extra_deny",
            _validate_extra_deny_paths(self.extra_deny, self.platform_kind),
        )
        object.__setattr__(
            self,
            "extra_components",
            _validate_named_components(self.extra_components),
        )
        object.__setattr__(
            self,
            "extra_root_directories",
            _validate_named_components(self.extra_root_directories),
        )
        object.__setattr__(
            self,
            "extra_cloud_sync_roots",
            _validate_named_components(self.extra_cloud_sync_roots),
        )
        object.__setattr__(
            self,
            "extra_secret_patterns",
            _validate_secret_patterns(self.extra_secret_patterns),
        )

    @property
    def floor(self) -> GuardrailFloor:
        return HARDCODED_FLOOR


def _resolve_platform_kind(
    platform_kind: str | None, policy: GuardrailPolicy | None
) -> str:
    """Explicit argument, then policy pin, then host; unknown kinds raise."""

    if platform_kind is None and policy is not None:
        platform_kind = policy.platform_kind
    return triage_platform.get_profile(platform_kind).kind


# Code points that the Windows invariant case table leaves unchanged even
# though ``str.lower`` folds them.  ``ntpath.normcase`` is not ``str.lower``:
# it calls ``LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, ...)``, whose
# table predates several scripts and some newer case pairs.  Measured on
# Windows 11 10.0.26300 / CPython 3.15.2 (Unicode 17.0.0 in ``str.lower``);
# ``WindowsCaseTableParityTest`` asserts equality with ``ntpath.normcase`` for
# every code point on a Windows host, so a host whose table moves fails that
# test instead of drifting silently.  Regenerate this tuple from the test's
# failure list if that ever happens.
_WINDOWS_UNFOLDED_RANGES = (
    "0130 01c5 01c8 01cb 01f2 037f 03f4 0524 0526 0528 052a 052c 052e 10c7 "
    "10cd 13a0-13f5 1c89 1c90-1cba 1cbd-1cbf 1e9e 2126 212a-212b 2c2f 2c70 "
    "2c7e-2c7f 2ceb 2ced 2cf2 a660 a698 a69a a78d a790 a792 a796 a798 a79a "
    "a79c a79e a7a0 a7a2 a7a4 a7a6 a7a8 a7aa-a7ae a7b0-a7b4 a7b6 a7b8 a7ba "
    "a7bc a7be a7c0 a7c2 a7c4-a7c7 a7c9 a7cb-a7cc a7ce a7d0 a7d2 a7d4 a7d6 "
    "a7d8 a7da a7dc a7f5 104b0-104d3 10570-1057a 1057c-1058a 1058c-10592 "
    "10594-10595 10c80-10cb2 10d50-10d65 118a0-118bf 16e40-16e5f 16ea0-16eb8 "
    "1e900-1e921"
)


def _code_points(encoded: str) -> frozenset[int]:
    """Expand ``"0130 13a0-13f5"`` into the code points it names."""

    points: set[int] = set()
    for span in encoded.split():
        low, _, high = span.partition("-")
        points.update(range(int(low, 16), int(high or low, 16) + 1))
    return frozenset(points)


_WINDOWS_UNFOLDED = _code_points(_WINDOWS_UNFOLDED_RANGES)


def _windows_lower(text: str) -> str:
    """Fold case exactly as the Windows invariant case table does.

    ``ntpath.normcase`` does not delegate to ``str.lower``; it calls the native
    ``LCMapStringEx`` table, which maps one code point at a time with no
    context.  ``str.lower`` differs in two ways that both change whether a deny
    prefix matches: it applies the context-sensitive final-sigma rule
    (``"A\\u03a3"`` folds to ``a\\u03c2`` where Windows folds to ``a\\u03c3``),
    and it folds the code points above that the Windows table predates
    (``U+0130`` even expands to two code points).  Folding one code point at a
    time and leaving the measured set untouched reproduces the native form, so
    an entry stored by a Windows host still matches when it is replayed here.
    """

    return "".join(
        char if ord(char) in _WINDOWS_UNFOLDED else char.lower() for char in text
    )


def _normalize_foreign(path: str | os.PathLike[str], kind: str) -> str:
    """Normalize a path of another OS under that OS's own rules.

    The drive letter or UNC share is preserved: ``C:\\Vault`` and ``D:\\Vault``
    are different roots and must never collapse into one another.  The root is
    folded with the rest of the path exactly as the native normaliser folds it,
    so a mixed-case spelling matches while Unicode forms that differ only under
    ``casefold`` (``Straße`` / ``Strasse``) stay distinct.  Relative and
    drive-relative forms are refused because the other host's cwd is unknown.
    """

    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw:
        raise ValueError("path must be a non-empty string")
    if "\x00" in raw:
        raise ValueError("path must not contain NUL")
    if re.match(r"^[\\/]{2}[?.][\\/]", raw):
        raise ValueError("device namespace path forms are not allowed")
    if kind == triage_platform.PLATFORM_POSIX:
        return _normalize_foreign_posix(raw)
    return _normalize_foreign_windows(raw)


def _normalize_foreign_posix(raw: str) -> str:
    if not raw.startswith("/"):
        raise ValueError("path must be absolute")
    parts: list[str] = []
    for component in raw.split("/"):
        if not component:
            continue
        if ":" in component:
            raise ValueError(
                "alternate data streams or extra drive colons are not allowed"
            )
        # Raises for ".", "..", invalid characters, trailing dots/spaces and
        # reserved device names, so a foreign replay refuses exactly what the
        # native validator refuses.
        validate_path_component(component)
        parts.append(component)
    return "/" + "/".join(parts) if parts else "/"


def _normalize_foreign_windows(raw: str) -> str:
    drive, tail = ntpath.splitdrive(raw)
    if ":" in raw and not (
        len(drive) == 2
        and drive[0].isalpha()
        and drive[1] == ":"
        and ":" not in raw[2:]
    ):
        raise ValueError("alternate data streams or extra drive colons are not allowed")
    if len(drive) == 2 and drive[1] == ":":
        if not tail.startswith(("\\", "/")):
            raise ValueError("drive-relative path forms are not allowed")
        prefix = _windows_lower(drive)
    elif drive and raw.startswith(("\\\\", "//")):
        # The server and share are path components: they get the component
        # rules and are folded with the rest, so ``\\Server\Vault`` and
        # ``\\server\vault`` are the same UNC root.
        share = [part for part in re.split(r"[\\/]+", drive.lstrip("\\/")) if part]
        for component in share:
            validate_path_component(component)
        prefix = "\\\\" + "\\".join(_windows_lower(part) for part in share)
    else:
        raise ValueError("path must be absolute")
    parts: list[str] = []
    for component in re.split(r"[\\/]+", tail):
        if not component:
            continue
        validate_path_component(component)
        parts.append(_windows_lower(component))
    if parts:
        return prefix + "\\" + "\\".join(parts)
    # A drive root keeps its separator: bare ``D:`` is drive-relative, so the
    # absolute root ``d:\`` must re-normalise to itself when a stored policy
    # entry is normalised again at use time.
    return prefix + "\\" if len(prefix) == 2 else prefix


def _normalize_for_platform(path: str | os.PathLike[str], kind: str) -> str:
    """Host paths use the host canonicaliser; foreign paths use their own rules."""

    if kind == triage_platform.platform_kind():
        return normalize_path(validate_path_form(path))
    return _normalize_foreign(path, kind)


def _require_host_kind(kind: str) -> None:
    """A foreign pin may replay strings, never inspect the live filesystem."""

    if kind != triage_platform.platform_kind():
        raise triage_platform.UnsupportedPlatform(
            "foreign platform_kind not permitted for live filesystem operations"
        )


def _split_parts(
    normalized: str, kind: str | None = None
) -> tuple[str, list[str]]:
    splitdrive = (
        ntpath.splitdrive
        if kind == triage_platform.PLATFORM_WINDOWS
        else os.path.splitdrive
    )
    drive, tail = splitdrive(normalized)
    parts = [part.casefold() for part in re.split(r"[\\/]+", tail) if part]
    return drive.casefold(), parts


def _root_component(parts: list[str]) -> str:
    return parts[0] if parts else ""


def _is_at_or_below(path_norm: str, root_norm: str) -> bool:
    """True when ``path_norm`` equals ``root_norm`` or is inside it."""

    path_norm = path_norm.rstrip("\\/")
    root_norm = root_norm.rstrip("\\/")
    if path_norm == root_norm:
        return True
    return any(path_norm.startswith(root_norm + sep) for sep in ("\\", "/"))


def _contains_sequence(parts: list[str], sequence: tuple[str, ...]) -> bool:
    size = len(sequence)
    if size == 0 or len(parts) < size:
        return False
    for index in range(len(parts) - size + 1):
        if tuple(parts[index : index + size]) == sequence:
            return True
    return False


def _is_secret_path_normalized(
    normalized: str,
    extra_patterns: Iterable[str] | None = None,
    *,
    kind: str | None = None,
) -> bool:
    _drive, parts = _split_parts(normalized, kind)
    if not parts:
        return False
    name = parts[-1]
    if name in _SECRET_FILE_NAMES:
        return True
    if name.startswith(".env."):
        return True
    if name.endswith(_SECRET_FILE_SUFFIXES):
        return True
    for tail in _SECRET_PATH_TAILS:
        if len(parts) >= len(tail) and tuple(parts[-len(tail) :]) == tail:
            return True
    if extra_patterns:
        for pattern in _validate_secret_patterns(extra_patterns):
            pattern_parts = pattern.split("/")
            if len(pattern_parts) <= len(parts):
                tail_text = "/".join(parts[-len(pattern_parts) :])
                if fnmatch.fnmatchcase(tail_text, pattern):
                    return True
    return False


def is_secret_path(
    path: str | os.PathLike[str],
    extra_patterns: Iterable[str] | None = None,
) -> bool:
    """Return True for files that may contain credentials (never open them).

    Uses :func:`canonicalize_policy_path` so short names and case/separator
    variants cannot bypass secret detection.  Invalid path forms fail closed.
    """

    try:
        normalized = canonicalize_policy_path(path)
    except (TypeError, ValueError):
        return True
    return _is_secret_path_normalized(normalized, extra_patterns)


def _normalize_extra_deny(
    extra_deny: Iterable[str | os.PathLike[str]] | None, kind: str
) -> list[str]:
    if not extra_deny:
        return []
    if kind == triage_platform.platform_kind():
        return [normalize_path(item) for item in extra_deny]
    return [_normalize_foreign(item, kind) for item in extra_deny]


def _combined_extra_deny(
    extra_deny: Iterable[str | os.PathLike[str]] | None,
    policy: GuardrailPolicy | None,
    kind: str,
) -> list[str]:
    combined = _normalize_extra_deny(extra_deny, kind)
    if policy is not None:
        combined.extend(_normalize_extra_deny(policy.extra_deny, kind))
    return combined


def _is_protected_normalized(
    normalized: str,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    *,
    policy: GuardrailPolicy | None = None,
    platform_kind: str | None = None,
) -> tuple[bool, str]:
    """String-only deny-list/secret check over an already-normalized path.

    This never touches the filesystem, so callers that must be reproducible (for
    example offline derived-artifact exports) can rely on it.  Cloud-placeholder
    inspection and short-name expansion are intentionally out of scope here.
    """

    kind = _resolve_platform_kind(platform_kind, policy)
    root_labels = dict(triage_platform.deny_roots(kind))
    _drive, parts = _split_parts(normalized, kind)

    for root_norm in _combined_extra_deny(extra_deny, policy, kind):
        if _is_at_or_below(normalized, root_norm):
            return True, "protected location: extra deny-list prefix"

    if parts and _root_component(parts) in root_labels:
        label = root_labels[_root_component(parts)]
        return True, f"protected location: {label}"

    if policy is not None and parts:
        extra_roots = {entry.casefold() for entry in policy.extra_root_directories}
        if _root_component(parts) in extra_roots:
            return True, "protected location: configured deny-list root directory"

    for component, label in triage_platform.deny_components(kind):
        if component in parts:
            return True, f"protected location: {label}"

    if policy is not None and policy.extra_components:
        extra_components = {entry.casefold() for entry in policy.extra_components}
        if any(part in extra_components for part in parts):
            return True, "protected location: configured deny-list component"

    if any(part in _CLOUD_SYNC_ROOTS for part in parts):
        return True, "protected location: cloud sync root"

    if policy is not None and policy.extra_cloud_sync_roots:
        extra_clouds = {entry.casefold() for entry in policy.extra_cloud_sync_roots}
        if any(part in extra_clouds for part in parts):
            return True, "protected location: configured cloud sync root"

    for sequence, label in _BROWSER_SUBPATHS:
        if _contains_sequence(parts, sequence):
            return True, f"protected location: {label}"

    extra_patterns = policy.extra_secret_patterns if policy is not None else None
    if _is_secret_path_normalized(
        normalized, extra_patterns=extra_patterns, kind=kind
    ):
        return True, "protected location: secret-bearing file"

    return False, ""


def _is_protected_path(
    path: str | os.PathLike[str],
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    *,
    policy: GuardrailPolicy | None = None,
    include_cloud_placeholder: bool = True,
    platform_kind: str | None = None,
) -> tuple[bool, str]:
    kind = _resolve_platform_kind(platform_kind, policy)
    _require_host_kind(kind)
    try:
        normalized = canonicalize_policy_path(path)
    except (TypeError, ValueError) as error:
        return True, f"invalid path form: {error}"
    blocked, reason = _is_protected_normalized(
        normalized, extra_deny, policy=policy, platform_kind=kind
    )
    if blocked:
        return True, reason

    if include_cloud_placeholder and is_cloud_placeholder(normalized):
        return True, "protected location: cloud placeholder"

    return False, ""


def is_protected_path(
    path: str | os.PathLike[str],
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    *,
    policy: GuardrailPolicy | None = None,
    platform_kind: str | None = None,
) -> tuple[bool, str]:
    """Return ``(blocked, reason)`` for a hard deny-list check.

    The check is order-stable and returns a generic reason.  It never echoes file
    contents and never opens the candidate path.  ``extra_deny`` entries and
    validated :class:`GuardrailPolicy` extras are case-insensitive additions
    supplied by config or the caller; they can only add protection, never remove
    the hardcoded floor.  ``platform_kind`` pins the deny tables (default: host).
    A pin that is not this host raises :class:`triage_platform.UnsupportedPlatform`:
    this helper performs live filesystem checks, so it must never be aimed at
    another OS's paths.
    """

    return _is_protected_path(
        path, extra_deny, policy=policy, platform_kind=platform_kind
    )


def is_protected_path_name(
    path: str | os.PathLike[str],
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    *,
    policy: GuardrailPolicy | None = None,
    platform_kind: str | None = None,
) -> tuple[bool, str]:
    """Return ``(blocked, reason)`` using only the path string (no ``lstat``).

    Unlike :func:`is_protected_path`, this helper never inspects the filesystem:
    it skips cloud-placeholder detection and Windows short-name expansion because
    both depend on live filesystem state that is not part of a stored database
    snapshot.  It is intended for read-only derived exports that must render
    byte-identical output for identical snapshots.  Callers that act on a real
    path (scanner, executor) must keep using :func:`is_protected_path`.

    ``platform_kind`` pins the path rules and deny tables to the snapshot's OS so
    absolute paths get the same verdict on any host.  An unknown kind raises.  A
    foreign pin is replay-only: it reads no live filesystem state, which is why
    the drive/share identity is kept and never merged.
    """

    kind = _resolve_platform_kind(platform_kind, policy)
    try:
        normalized = _normalize_for_platform(path, kind)
    except (TypeError, ValueError) as error:
        return True, f"invalid path form: {error}"
    return _is_protected_normalized(
        normalized, extra_deny, policy=policy, platform_kind=kind
    )


def is_safe_to_traverse(
    path: str | os.PathLike[str],
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    *,
    policy: GuardrailPolicy | None = None,
    platform_kind: str | None = None,
    is_root: bool = False,
) -> tuple[bool, str]:
    """Combined deny-list, reparse-point, and cloud-placeholder gate.

    A path is safe only when it is not protected, not a reparse point, and not a
    cloud placeholder.  Reparse points are reported rather than followed.  On
    POSIX a mount point is also refused, unless ``is_root`` marks it as the root
    the caller chose to walk.  A pin that is not this host raises: traversal is a
    live filesystem operation.
    """

    kind = _resolve_platform_kind(platform_kind, policy)
    blocked, reason = is_protected_path(
        path, extra_deny=extra_deny, policy=policy, platform_kind=kind
    )
    if blocked:
        return False, reason
    if is_reparse_point(path):
        return False, "reparse point (junction/symlink); target not followed"
    if is_cloud_placeholder(path):
        return False, "cloud placeholder; content not recalled"
    if kind == triage_platform.PLATFORM_POSIX and not is_root:
        target = posixpath.abspath(os.path.expanduser(os.fspath(path)))
        try:
            if triage_platform.get_profile(kind).is_mount_point(target):
                return False, "mount point; other filesystem not traversed"
        except triage_platform.PlatformError:
            return False, "mount identity unknown"
    return True, ""


# --------------------------------------------------------------------------- #
# Shared component-wise guardrail contract
# --------------------------------------------------------------------------- #


class GuardrailBlocked(PermissionError):
    """Raised when a guarded file open is refused by the shared contract."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class GuardrailPathResult:
    """Outcome of walking every component of a path with ``os.lstat``."""

    safe: bool
    reason: str
    path: str = ""
    anchor: str = ""
    exists: bool = False
    info: os.stat_result | None = None
    nearest_existing: str | None = None


def _stat_is_reparse(info: os.stat_result) -> bool:
    attributes = getattr(info, "st_file_attributes", 0)
    return bool(attributes & FILE_ATTRIBUTE_REPARSE_POINT) or stat.S_ISLNK(info.st_mode)


def _stat_is_cloud(info: os.stat_result) -> bool:
    attributes = getattr(info, "st_file_attributes", 0)
    return bool(attributes & CLOUD_PLACEHOLDER_ATTRIBUTES)


def _blocked_result(
    reason: str,
    path: str,
    anchor: str,
    *,
    exists: bool = False,
    info: os.stat_result | None = None,
    nearest_existing: str | None = None,
) -> GuardrailPathResult:
    return GuardrailPathResult(
        safe=False,
        reason=reason,
        path=path,
        anchor=anchor,
        exists=exists,
        info=info,
        nearest_existing=nearest_existing,
    )


def _path_prefixes(path: str) -> list[str]:
    target = Path(path)
    return [str(prefix) for prefix in reversed((target, *target.parents))]


def check_guarded_path(
    path: str | os.PathLike[str],
    *,
    anchor: str | os.PathLike[str] | None = None,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: GuardrailPolicy | None = None,
    allow_missing: bool = False,
) -> GuardrailPathResult:
    """Walk every component from the volume/anchor root to ``path``.

    Each existing component is checked with ``os.lstat`` (never a link-following
    ``stat``) for protected/denied paths, reparse points, cloud placeholders, and
    directory shape.  The anchor is validated through its own ancestor chain
    before it is trusted as a containment root.  Missing destinations are accepted
    only with ``allow_missing=True``; their nearest existing ancestor is still
    verified.  Invalid path forms are rejected before any filesystem access.
    """

    try:
        raw_path = validate_path_form(path, require_absolute=True)
    except (TypeError, ValueError) as error:
        return _blocked_result(f"invalid path form: {error}", "", "")

    target_abs = os.path.abspath(raw_path)
    if anchor is None:
        drive, _tail = os.path.splitdrive(target_abs)
        anchor_abs = drive + os.sep if drive else os.sep
    else:
        try:
            raw_anchor = validate_path_form(anchor, require_absolute=True)
        except (TypeError, ValueError) as error:
            return _blocked_result(
                f"invalid anchor path form: {error}", target_abs, ""
            )
        anchor_abs = os.path.abspath(raw_anchor)
        if not _is_at_or_below(
            normalize_path(target_abs), normalize_path(anchor_abs)
        ):
            return _blocked_result(
                "path is outside the guarded anchor", target_abs, anchor_abs
            )

    try:
        combined_extra_deny = _validate_extra_deny_paths(extra_deny)
    except (TypeError, ValueError) as error:
        return _blocked_result(
            f"invalid extra deny path: {error}", target_abs, anchor_abs
        )
    if policy is not None:
        combined_extra_deny = tuple(
            dict.fromkeys((*combined_extra_deny, *policy.extra_deny))
        )

    prefixes = _path_prefixes(target_abs)
    target_norm = normalize_path(target_abs)
    anchor_norm = normalize_path(anchor_abs)
    anchor_index = -1
    for index, prefix in enumerate(prefixes):
        if normalize_path(prefix) == anchor_norm:
            anchor_index = index
            break
    if anchor_index < 0:
        return _blocked_result(
            "anchor is not an ancestor of path", target_abs, anchor_abs
        )

    nearest_existing: str | None = None
    leaf_info: os.stat_result | None = None
    missing_started = False
    last_index = len(prefixes) - 1
    for index, prefix in enumerate(prefixes):
        blocked, reason = _is_protected_path(
            prefix,
            combined_extra_deny,
            policy=policy,
            include_cloud_placeholder=False,
        )
        if blocked:
            return _blocked_result(reason, target_abs, anchor_abs)

        try:
            info = os.lstat(prefix)
        except FileNotFoundError:
            if index <= anchor_index:
                return _blocked_result(
                    "anchor path does not exist",
                    target_abs,
                    anchor_abs,
                    nearest_existing=nearest_existing,
                )
            if not allow_missing:
                return _blocked_result(
                    "path does not exist",
                    target_abs,
                    anchor_abs,
                    nearest_existing=nearest_existing,
                )
            missing_started = True
            continue
        except OSError as error:
            return _blocked_result(
                f"could not stat path: {redact_text(str(error))}",
                target_abs,
                anchor_abs,
                nearest_existing=nearest_existing,
            )

        if missing_started:
            return _blocked_result(
                "path changed during validation",
                target_abs,
                anchor_abs,
                nearest_existing=nearest_existing,
            )

        if _stat_is_reparse(info):
            return _blocked_result(
                "reparse point (junction/symlink); target not followed",
                target_abs,
                anchor_abs,
            )
        if _stat_is_cloud(info):
            return _blocked_result(
                "cloud placeholder; content not recalled", target_abs, anchor_abs
            )

        is_directory = stat.S_ISDIR(info.st_mode)
        if index <= anchor_index and not is_directory:
            return _blocked_result(
                "anchor is not a directory",
                target_abs,
                anchor_abs,
                nearest_existing=nearest_existing,
            )
        if index < last_index and not is_directory:
            return _blocked_result(
                "path ancestor is not a directory",
                target_abs,
                anchor_abs,
                nearest_existing=nearest_existing,
            )

        nearest_existing = prefix
        if index == last_index:
            leaf_info = info

    if missing_started:
        return GuardrailPathResult(
            safe=True,
            reason="",
            path=target_abs,
            anchor=anchor_abs,
            exists=False,
            info=None,
            nearest_existing=nearest_existing,
        )
    return GuardrailPathResult(
        safe=True,
        reason="",
        path=target_abs,
        anchor=anchor_abs,
        exists=True,
        info=leaf_info,
        nearest_existing=nearest_existing,
    )


def create_guarded_directory(
    directory: str | os.PathLike[str],
    *,
    anchor: str | os.PathLike[str] | None = None,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: GuardrailPolicy | None = None,
) -> GuardrailPathResult:
    """Create only missing validated directory components, then re-verify.

    Existing components must already pass :func:`check_guarded_path`.  Each new
    directory is created one component at a time below the verified nearest
    existing ancestor and rechecked for links/reparse points immediately after
    creation; the final path is re-verified before returning.
    """

    initial = check_guarded_path(
        directory,
        anchor=anchor,
        extra_deny=extra_deny,
        policy=policy,
        allow_missing=True,
    )
    if not initial.safe:
        return initial
    if initial.exists:
        if initial.info is None or not stat.S_ISDIR(initial.info.st_mode):
            return _blocked_result(
                "path exists and is not a directory",
                initial.path,
                initial.anchor,
                exists=True,
                info=initial.info,
                nearest_existing=initial.nearest_existing,
            )
        return initial

    nearest = initial.nearest_existing or initial.anchor
    target = Path(initial.path)
    nearest_path = Path(nearest)
    missing: list[Path] = []
    cursor = target
    while normalize_path(cursor) != normalize_path(nearest_path):
        missing.append(cursor)
        parent = cursor.parent
        if parent == cursor:
            return _blocked_result(
                "could not determine directory creation chain",
                initial.path,
                initial.anchor,
                nearest_existing=nearest,
            )
        cursor = parent
    missing.reverse()

    for component_path in missing:
        parent = component_path.parent
        parent_result = check_guarded_path(
            parent,
            anchor=anchor,
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=False,
        )
        if not parent_result.safe:
            return parent_result
        if parent_result.info is None or not stat.S_ISDIR(parent_result.info.st_mode):
            return _blocked_result(
                "path ancestor is not a directory",
                initial.path,
                parent_result.anchor,
                nearest_existing=parent_result.nearest_existing,
            )

        before = check_guarded_path(
            component_path,
            anchor=anchor,
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=True,
        )
        if not before.safe:
            return before
        if before.exists:
            if before.info is None or not stat.S_ISDIR(before.info.st_mode):
                return _blocked_result(
                    "path exists and is not a directory",
                    str(component_path),
                    before.anchor,
                    exists=True,
                    info=before.info,
                    nearest_existing=before.nearest_existing,
                )
            continue

        try:
            os.mkdir(component_path)
        except FileExistsError:
            pass
        except OSError as error:
            return _blocked_result(
                f"could not create directory: {redact_text(str(error))}",
                str(component_path),
                before.anchor,
                nearest_existing=before.nearest_existing,
            )

        after = check_guarded_path(
            component_path,
            anchor=anchor,
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=False,
        )
        if not after.safe:
            return after
        if after.info is None or not stat.S_ISDIR(after.info.st_mode):
            return _blocked_result(
                "created path is not a directory",
                str(component_path),
                after.anchor,
                exists=after.exists,
                info=after.info,
                nearest_existing=after.nearest_existing,
            )

    final = check_guarded_path(
        target,
        anchor=anchor,
        extra_deny=extra_deny,
        policy=policy,
        allow_missing=False,
    )
    if final.safe and (
        final.info is None or not stat.S_ISDIR(final.info.st_mode)
    ):
        return _blocked_result(
            "path exists and is not a directory",
            final.path,
            final.anchor,
            exists=final.exists,
            info=final.info,
            nearest_existing=final.nearest_existing,
        )
    return final


def _stat_identity_mismatch(
    expected: os.stat_result, actual: os.stat_result
) -> str:
    if not (
        stat.S_ISREG(expected.st_mode) and stat.S_ISREG(actual.st_mode)
    ):
        return "path is not a regular file"
    if expected.st_dev != actual.st_dev or expected.st_ino != actual.st_ino:
        return "file identity changed before open; refusing to read"
    if (
        expected.st_size != actual.st_size
        or expected.st_mtime_ns != actual.st_mtime_ns
    ):
        return "file changed before open; refusing to read"
    return ""


@contextmanager
def open_guarded_file(
    path: str | os.PathLike[str],
    *,
    anchor: str | os.PathLike[str] | None = None,
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
    policy: GuardrailPolicy | None = None,
) -> Iterator[tuple[BinaryIO, os.stat_result]]:
    """Open a regular file only after the shared component gate succeeds.

    The returned handle has been compared with the validated ``lstat`` using
    ``os.fstat`` dev/ino, size, and mtime, and the path is revalidated after open
    before the handle is yielded.  Python's Windows stdlib has no handle-relative
    path operations, so a residual TOCTOU window remains between the final path
    check and reads/moves; callers must re-check immediately before any atomic
    operation and must never resolve a junction target to decide safety.
    """

    result = check_guarded_path(
        path,
        anchor=anchor,
        extra_deny=extra_deny,
        policy=policy,
        allow_missing=False,
    )
    if not result.safe:
        raise GuardrailBlocked(result.reason)
    if result.info is None or not stat.S_ISREG(result.info.st_mode):
        raise GuardrailBlocked("path is not a regular file")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    fd = -1
    try:
        try:
            fd = os.open(result.path, flags)
        except OSError as error:
            raise GuardrailBlocked(
                "could not open guarded file: " + redact_text(str(error))
            ) from error
        try:
            handle_info = os.fstat(fd)
        except OSError as error:
            raise GuardrailBlocked(
                "could not stat opened file: " + redact_text(str(error))
            ) from error
        mismatch = _stat_identity_mismatch(result.info, handle_info)
        if mismatch:
            raise GuardrailBlocked(mismatch)

        post = check_guarded_path(
            result.path,
            anchor=anchor,
            extra_deny=extra_deny,
            policy=policy,
            allow_missing=False,
        )
        if not post.safe:
            raise GuardrailBlocked(post.reason)
        if post.info is None:
            raise GuardrailBlocked("path disappeared after open")
        mismatch = _stat_identity_mismatch(handle_info, post.info)
        if mismatch:
            raise GuardrailBlocked(mismatch)

        try:
            handle = os.fdopen(fd, "rb")
        except OSError as error:
            raise GuardrailBlocked(
                "could not wrap guarded file handle: " + redact_text(str(error))
            ) from error
        fd = -1
        with handle:
            yield handle, handle_info
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


# --------------------------------------------------------------------------- #
# Reparse points, cloud placeholders, and safe iteration
# --------------------------------------------------------------------------- #


def _lstat(path: str | os.PathLike[str]) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except OSError:
        return None


def is_reparse_point(path: str | os.PathLike[str]) -> bool:
    """Detect Windows junctions/symlinks without following them.

    Uses ``os.lstat`` so a broken junction or symlink is still detected.  The
    function also works for POSIX symlinks via ``stat.S_ISLNK``.
    """

    info = _lstat(path)
    if info is None:
        return False
    return _stat_is_reparse(info)


def is_cloud_placeholder(path: str | os.PathLike[str]) -> bool:
    """Detect OneDrive/Dropbox-style cloud placeholders via file attributes."""

    info = _lstat(path)
    if info is None:
        return False
    return _stat_is_cloud(info)


def iter_safe_entries(
    directory: str | os.PathLike[str],
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
) -> Iterator[os.DirEntry[str]]:
    """Yield directory entries that pass the traversal gate.

    ``os.scandir`` is used deliberately: it does not follow links unless asked,
    and the caller receives ``DirEntry`` objects whose cached metadata avoids a
    second ``stat``.  Protected entries, reparse points, and cloud placeholders are
    omitted entirely.
    """

    with os.scandir(directory) as entries:
        for entry in sorted(entries, key=lambda item: os.path.normcase(item.name)):
            safe, _reason = is_safe_to_traverse(entry.path, extra_deny=extra_deny)
            if safe:
                yield entry


def walk_safe(
    root: str | os.PathLike[str],
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
) -> Iterator[os.DirEntry[str]]:
    """Depth-first walk that never follows reparse points or protected entries."""

    root_safe, _reason = is_safe_to_traverse(root, extra_deny=extra_deny, is_root=True)
    if not root_safe:
        return

    pending: list[str] = [os.path.abspath(os.fspath(root))]
    while pending:
        current = pending.pop()
        try:
            entries = list(iter_safe_entries(current, extra_deny=extra_deny))
        except OSError:
            continue
        child_directories: list[str] = []
        for entry in entries:
            yield entry
            try:
                if entry.is_dir(follow_symlinks=False):
                    child_directories.append(entry.path)
            except OSError:
                continue
        pending.extend(reversed(child_directories))


# --------------------------------------------------------------------------- #
# Redaction
# --------------------------------------------------------------------------- #

_SECRET_KEY_PATTERN = (
    r"(?:[A-Za-z0-9]+[_-])*"
    r"(?:api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|"
    r"client[_-]?secret|secret|token|password|passwd|pwd|auth)"
)
_QUOTED_VALUE = (
    r"""(?P<qv>["'])(?:(?!(?P=qv))[^\\\r\n]|\\[^\r\n]){0,4096}(?P=qv)"""
)
_QUOTED_KEY_VALUE = re.compile(
    r"""(?i)(?P<qkey>(?P<qk>["'])"""
    + _SECRET_KEY_PATTERN
    + r"""(?P=qk))(?P<sep>\s{0,32}[:=]\s{0,32})"""
    + _QUOTED_VALUE
)
_QUOTED_VALUE_ASSIGNMENT = re.compile(
    r"""(?i)(?<![A-Za-z0-9_"'.-])(?P<key>"""
    + _SECRET_KEY_PATTERN
    + r""")(?P<sep>\s{0,32}[:=]\s{0,32})"""
    + _QUOTED_VALUE
)
_UNQUOTED_VALUE_ASSIGNMENT = re.compile(
    r"""(?i)(?<![A-Za-z0-9_"'.-])(?P<key>"""
    + _SECRET_KEY_PATTERN
    + r""")(?P<sep>\s{0,32}[:=]\s{0,32})(?!\[REDACTED\])(?!["'])"""
    r"""(?P<val>[^\s,;"'\[\]{}#]{1,4096})"""
)

_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    # OpenAI/Anthropic-style secret keys.
    re.compile(
        r"(?i)(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{8,512}(?![A-Za-z0-9_-])"
    ),
    # GitHub classic and fine-grained personal access tokens.
    re.compile(
        r"(?i)(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{8,255}|"
        r"github_pat_[A-Za-z0-9_]{8,255})(?![A-Za-z0-9_])"
    ),
    # AWS access-key IDs.
    re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{12,32}(?![A-Za-z0-9])"),
    # Slack tokens.
    re.compile(
        r"(?i)(?<![A-Za-z0-9-])xox[baprs]-[A-Za-z0-9-]{8,255}(?![A-Za-z0-9-])"
    ),
    # Google API keys.
    re.compile(
        r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{8,255}(?![A-Za-z0-9_-])"
    ),
    # Standalone JWTs (header.payload.signature).
    re.compile(
        r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{1,512}\."
        r"eyJ[A-Za-z0-9_-]{1,512}\.[A-Za-z0-9_-]{0,512}(?![A-Za-z0-9_-])"
    ),
)

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        REDACTED,
    ),
    (
        re.compile(
            r"(?i)\b(authorization\s*:\s*(?:bearer|basic|token)\s+)([^\s,;\"']+)"
        ),
        r"\1" + REDACTED,
    ),
    (
        _QUOTED_KEY_VALUE,
        r"\g<qkey>\g<sep>\g<qv>" + REDACTED + r"\g<qv>",
    ),
    (
        _QUOTED_VALUE_ASSIGNMENT,
        r"\g<key>\g<sep>\g<qv>" + REDACTED + r"\g<qv>",
    ),
    (
        _UNQUOTED_VALUE_ASSIGNMENT,
        r"\g<key>\g<sep>" + REDACTED,
    ),
    (
        re.compile(r"(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)(@)"),
        r"\1" + REDACTED + r"\3",
    ),
    (
        re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})"),
        r"\1" + REDACTED,
    ),
    *((pattern, REDACTED) for pattern in _TOKEN_PATTERNS),
    (
        re.compile(r"(?i)(?<![\w.-])(\.env(?:\.[\w-]+)?|\.envrc)(?![\w.-])"),
        REDACTED_ENV_FILE,
    ),
)


def redact_text(text: str) -> str:
    """Redact credential-shaped substrings before logging or building dossiers."""

    if not isinstance(text, str):
        return ""
    for pattern, replacement in _REDACTION_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


class SecretRedactor:
    """Replace registered secret values and credential-shaped text.

    Registered values stay in memory only and are never included in ``repr`` or
    error messages.  Use this at every output boundary (logs, dossiers, reports).
    """

    def __init__(self, values: Iterable[str] | None = None) -> None:
        self._values: set[str] = set()
        if values:
            for value in values:
                self.register(value)

    def register(self, value: str) -> None:
        if isinstance(value, str) and len(value) >= 4 and value != REDACTED:
            self._values.add(value)

    def redact(self, text: str) -> str:
        if not isinstance(text, str):
            return ""
        for value in sorted(self._values, key=len, reverse=True):
            text = text.replace(value, REDACTED)
        return redact_text(text)

    def __len__(self) -> int:
        return len(self._values)

    def __repr__(self) -> str:
        return f"SecretRedactor(values=<{len(self._values)} redacted>)"


# --------------------------------------------------------------------------- #
# Config loading and validation (Infisical-first, no plaintext secrets)
# --------------------------------------------------------------------------- #


def _looks_like_secret_reference(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    return stripped.startswith(_SECRET_REFERENCE_PREFIXES)


def _reject_plaintext_secrets(node: Any, trail: str = "config") -> None:
    if isinstance(node, Mapping):
        for key, value in node.items():
            key_text = str(key)
            location = f"{trail}.{key_text}"
            if key_text.casefold() in _PLAINTEXT_SECRET_KEYS and isinstance(value, str):
                if not _looks_like_secret_reference(value):
                    raise ConfigError(f"plaintext secret field not allowed: {location}")
            _reject_plaintext_secrets(value, location)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            _reject_plaintext_secrets(value, f"{trail}[{index}]")


def _require_deny_list_array(deny_list: Mapping[str, Any], key: str) -> list[str]:
    value = deny_list.get(key)
    if not isinstance(value, list) or not all(
        isinstance(entry, str) and entry.strip() for entry in value
    ):
        raise ConfigError(f"deny_list.{key} must be a JSON array of strings")
    return [entry.strip() for entry in value]


def _validate_config_path_array(mapping: Mapping[str, Any], location: str) -> None:
    key = location.rsplit(".", 1)[-1]
    value = mapping.get(key, [])
    if not isinstance(value, list):
        raise ConfigError(f"{location} must be a JSON array of absolute paths")
    try:
        _validate_extra_deny_paths(value)
    except (TypeError, ValueError) as error:
        raise ConfigError(f"{location} contains invalid path: {error}") from error


def _retain_floor(
    field_name: str,
    configured: list[str],
    floor: tuple[str, ...],
    *,
    validator: Any | None = None,
) -> None:
    validated: list[str] = []
    for entry in configured:
        try:
            validated.append(validator(entry) if validator is not None else entry)
        except ValueError as error:
            raise ConfigError(
                f"deny_list.{field_name} contains invalid entry: {error}"
            ) from error
    configured_set = {entry.casefold() for entry in validated}
    missing = [
        pattern for pattern in floor if pattern.casefold() not in configured_set
    ]
    if missing:
        raise ConfigError(
            f"deny_list.{field_name} cannot remove hardcoded protections: "
            + ", ".join(missing)
        )


def validate_quarantine_min_confidence(
    value: Any, *, label: str = "llm.quarantine_min_confidence"
) -> float:
    """Return a validated quarantine threshold or raise :class:`ValueError`.

    The 0.90 floor is immutable: callers may raise the threshold up to 1.0, but
    config, CLI, API, and executor paths cannot lower, disable, or type-bypass it.
    """

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(
            f"{label} must be a number between "
            f"{QUARANTINE_MIN_CONFIDENCE_FLOOR:.2f} and 1.0"
        )
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(
            f"{label} must be a finite number between "
            f"{QUARANTINE_MIN_CONFIDENCE_FLOOR:.2f} and 1.0"
        )
    if number < QUARANTINE_MIN_CONFIDENCE_FLOOR:
        raise ValueError(
            f"{label} cannot be below the immutable "
            f"{QUARANTINE_MIN_CONFIDENCE_FLOOR:.2f} confidence floor"
        )
    if number > 1.0:
        raise ValueError(f"{label} must be <= 1.0")
    return number


def validate_config(config: Mapping[str, Any]) -> None:
    """Validate the safety-critical shape of ``triage.config.json``.

    Raises :class:`ConfigError` without echoing secret values.  Additional keys are
    allowed for forward compatibility; safety invariants are not optional.  Config
    deny-list arrays may add entries beyond the hardcoded floors but cannot remove
    them or disable ``immutable``; ``llm.quarantine_min_confidence`` must be an
    explicit number at or above the immutable 0.90 floor;
    ``llm.allow_remote_egress`` must be a boolean (default false).
    """

    if not isinstance(config, Mapping):
        raise ConfigError("config must be a JSON object")
    if config.get("schema_version") != 1:
        raise ConfigError("unsupported or missing schema_version (expected 1)")

    secrets = config.get("secrets")
    if not isinstance(secrets, Mapping) or secrets.get("provider") != "infisical":
        raise ConfigError("secrets.provider must be 'infisical'")
    if secrets.get("forbid_dotenv") is not True:
        raise ConfigError("secrets.forbid_dotenv must be true")

    llm = config.get("llm")
    if not isinstance(llm, Mapping):
        raise ConfigError("llm section is required")
    try:
        validate_quarantine_min_confidence(
            llm.get("quarantine_min_confidence"),
            label="llm.quarantine_min_confidence",
        )
    except ValueError as error:
        raise ConfigError(str(error)) from error
    if "allow_remote_egress" in llm and not isinstance(
        llm.get("allow_remote_egress"), bool
    ):
        raise ConfigError("llm.allow_remote_egress must be a boolean")

    scan = config.get("scan")
    if not isinstance(scan, Mapping) or not isinstance(scan.get("roots"), list):
        raise ConfigError("scan.roots must be a JSON array")
    if scan.get("follow_reparse_points") is not False:
        raise ConfigError("scan.follow_reparse_points must be false")
    if "checkpoint_batch_size" in scan:
        batch_size = scan.get("checkpoint_batch_size")
        if (
            isinstance(batch_size, bool)
            or not isinstance(batch_size, int)
            or batch_size < 1
        ):
            raise ConfigError("scan.checkpoint_batch_size must be a positive integer")
    _validate_config_path_array(scan, "scan.extra_deny")

    quarantine = config.get("quarantine")
    if not isinstance(quarantine, Mapping):
        raise ConfigError("quarantine section is required")
    if quarantine.get("dry_run_default") is not True:
        raise ConfigError("quarantine.dry_run_default must be true")

    deny_list = config.get("deny_list")
    if not isinstance(deny_list, Mapping) or deny_list.get("immutable") is not True:
        raise ConfigError("deny_list.immutable must be true")

    components = _require_deny_list_array(deny_list, "components")
    _retain_floor(
        "components",
        components,
        COMPONENT_FLOOR,
        validator=validate_path_component,
    )
    root_directories = _require_deny_list_array(deny_list, "root_directories")
    _retain_floor(
        "root_directories",
        root_directories,
        ROOT_DIRECTORY_FLOOR,
        validator=validate_path_component,
    )
    cloud_sync_roots = _require_deny_list_array(deny_list, "cloud_sync_roots")
    _retain_floor(
        "cloud_sync_roots",
        cloud_sync_roots,
        CLOUD_SYNC_ROOT_FLOOR,
        validator=validate_path_component,
    )
    secret_files = _require_deny_list_array(deny_list, "secret_files")
    _retain_floor(
        "secret_files",
        secret_files,
        SECRET_FILE_FLOOR,
        validator=normalize_secret_pattern,
    )
    _validate_config_path_array(deny_list, "deny_list.extra_deny")

    _reject_plaintext_secrets(config)


def policy_from_config(config: Mapping[str, Any]) -> GuardrailPolicy:
    """Return validated config additions with the hardcoded floor kept separate.

    Reads ``scan.extra_deny``, optional ``deny_list.extra_deny`` path prefixes, and
    additive entries in ``deny_list.components``, ``deny_list.root_directories``,
    ``deny_list.cloud_sync_roots``, and ``deny_list.secret_files``.  Only entries
    beyond the hardcoded floors are returned as policy extras; the floor itself is
    always :data:`HARDCODED_FLOOR`.
    """

    validate_config(config)
    scan = config["scan"]
    deny_list = config["deny_list"]
    extra_deny = _validate_extra_deny_paths(
        [
            *scan.get("extra_deny", []),
            *deny_list.get("extra_deny", []),
        ]
    )
    component_floor = {entry.casefold() for entry, _label in _COMPONENT_DENY}
    root_floor = {entry.casefold() for entry, _label in _ROOT_DENY_DIRECTORIES}
    cloud_floor = {entry.casefold() for entry in _CLOUD_SYNC_ROOTS}
    secret_floor = {pattern.casefold() for pattern in SECRET_FILE_FLOOR}

    def additions(entries: list[str], floor: set[str]) -> tuple[str, ...]:
        return tuple(
            entry
            for entry in entries
            if entry.strip().casefold() not in floor
        )

    extra_secret_patterns = tuple(
        normalize_secret_pattern(entry)
        for entry in deny_list["secret_files"]
        if normalize_secret_pattern(entry) not in secret_floor
    )
    return GuardrailPolicy(
        extra_deny=extra_deny,
        extra_components=additions(deny_list["components"], component_floor),
        extra_root_directories=additions(
            deny_list["root_directories"], root_floor
        ),
        extra_cloud_sync_roots=additions(
            deny_list["cloud_sync_roots"], cloud_floor
        ),
        extra_secret_patterns=extra_secret_patterns,
    )


LOCAL_OVERLAY_SUFFIX = ".local.json"
LOCAL_OVERLAY_TOP_LEVEL_KEYS = frozenset({"scan", "drive_priority"})
LOCAL_OVERLAY_SCAN_KEYS = frozenset({"roots", "exclude_drive_letters"})


def local_overlay_path(config_path: str | os.PathLike[str]) -> Path:
    """Return the sibling ``<config>.local.json`` overlay path for a config file.

    ``config/triage.config.json`` maps to
    ``config/triage.config.local.json``.  The overlay file is gitignored so the
    tracked config can stay portable while a machine supplies local roots,
    drive priority, and excluded drive letters.
    """

    path = Path(config_path)
    if path.suffix.casefold() == ".json":
        return path.with_name(f"{path.stem}{LOCAL_OVERLAY_SUFFIX}")
    return path.with_name(f"{path.name}{LOCAL_OVERLAY_SUFFIX}")


def _validate_overlay_roots(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise ConfigError("local overlay scan.roots must be a JSON array")
    roots: list[str] = []
    for item in value:
        if (
            not isinstance(item, str)
            or not item.strip()
            or "\0" in item
        ):
            raise ConfigError(
                "local overlay scan.roots entries must be non-empty strings"
            )
        roots.append(item)
    return roots


def _validate_overlay_drive_letters(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise ConfigError(
            "local overlay scan.exclude_drive_letters must be a JSON array"
        )
    letters: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ConfigError(
                "local overlay scan.exclude_drive_letters entries must be "
                "single drive letters"
            )
        normalized = item.strip().rstrip(":").upper()
        if len(normalized) != 1 or not normalized.isalpha():
            raise ConfigError(
                "local overlay scan.exclude_drive_letters entries must be "
                "single drive letters"
            )
        letters.append(item)
    return letters


def _validate_overlay_drive_priority(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise ConfigError("local overlay drive_priority must be a JSON array")
    entries: list[dict[str, Any]] = []
    for index, entry in enumerate(value):
        if not isinstance(entry, Mapping):
            raise ConfigError(
                f"local overlay drive_priority[{index}] must be an object"
            )
        unknown = sorted(str(key) for key in entry if key not in {"pattern", "rank"})
        if unknown:
            raise ConfigError(
                f"local overlay drive_priority[{index}] has unsupported field(s): "
                + ", ".join(unknown)
            )
        pattern = entry.get("pattern")
        rank = entry.get("rank")
        if not isinstance(pattern, str) or not pattern.strip():
            raise ConfigError(
                f"local overlay drive_priority[{index}].pattern must be a "
                "non-empty string"
            )
        if isinstance(rank, bool) or not isinstance(rank, int):
            raise ConfigError(
                f"local overlay drive_priority[{index}].rank must be an integer"
            )
        entries.append({"pattern": pattern.strip(), "rank": rank})
    return entries


def _validate_local_overlay(overlay: Any) -> dict[str, Any]:
    """Validate the narrow, portable subset a local overlay may override."""

    if not isinstance(overlay, Mapping):
        raise ConfigError("local overlay must be a JSON object")
    unknown_top = sorted(
        str(key) for key in overlay if key not in LOCAL_OVERLAY_TOP_LEVEL_KEYS
    )
    if unknown_top:
        raise ConfigError(
            "local overlay cannot override field(s): " + ", ".join(unknown_top)
        )

    validated: dict[str, Any] = {}
    if "scan" in overlay:
        scan_overlay = overlay["scan"]
        if not isinstance(scan_overlay, Mapping):
            raise ConfigError("local overlay scan must be a JSON object")
        unknown_scan = sorted(
            str(key)
            for key in scan_overlay
            if key not in LOCAL_OVERLAY_SCAN_KEYS
        )
        if unknown_scan:
            raise ConfigError(
                "local overlay cannot override scan field(s): "
                + ", ".join(unknown_scan)
            )
        validated_scan: dict[str, Any] = {}
        if "roots" in scan_overlay:
            validated_scan["roots"] = _validate_overlay_roots(
                scan_overlay["roots"]
            )
        if "exclude_drive_letters" in scan_overlay:
            validated_scan["exclude_drive_letters"] = (
                _validate_overlay_drive_letters(
                    scan_overlay["exclude_drive_letters"]
                )
            )
        validated["scan"] = validated_scan

    if "drive_priority" in overlay:
        validated["drive_priority"] = _validate_overlay_drive_priority(
            overlay["drive_priority"]
        )
    return validated


def _apply_local_overlay(
    config: Mapping[str, Any], overlay: Mapping[str, Any]
) -> dict[str, Any]:
    validated_overlay = _validate_local_overlay(overlay)
    merged = copy.deepcopy(dict(config))
    scan_overlay = validated_overlay.get("scan", {})
    if "roots" in scan_overlay:
        merged["scan"]["roots"] = list(scan_overlay["roots"])
    if "exclude_drive_letters" in scan_overlay:
        merged["scan"]["exclude_drive_letters"] = list(
            scan_overlay["exclude_drive_letters"]
        )
    if "drive_priority" in validated_overlay:
        merged["drive_priority"] = [
            dict(entry) for entry in validated_overlay["drive_priority"]
        ]
    validate_config(merged)
    return merged


def _read_local_overlay(path: Path) -> Any | None:
    if not os.path.lexists(path):
        return None
    raw_path = os.fspath(path)
    if is_secret_path(raw_path) or any(
        part.casefold().startswith(".env") for part in path.parts
    ):
        raise ConfigError(
            "refusing to load local overlay from a secret-bearing path"
        )
    if is_reparse_point(path):
        raise ConfigError("refusing to load local overlay from a reparse point")
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except json.JSONDecodeError as error:
        raise ConfigError("local overlay is not valid JSON") from error
    except OSError as error:
        raise ConfigError("local overlay could not be read") from error


def load_config(
    path: str | os.PathLike[str] | None = None,
    *,
    local_overlay: bool = True,
) -> dict[str, Any]:
    """Load and validate config JSON without reading environment or ``.env`` files.

    When ``local_overlay`` is true (the default), an optional sibling
    ``<config>.local.json`` file may override only ``scan.roots``,
    ``scan.exclude_drive_letters``, and ``drive_priority``.  Security-sensitive
    sections (secrets, deny-list, LLM, quarantine) cannot be overridden, and the
    merged result is revalidated with :func:`validate_config`.
    """

    config_path = Path(path) if path is not None else Path("config/triage.config.json")
    raw_path = os.fspath(config_path)
    if is_secret_path(raw_path) or any(
        part.casefold().startswith(".env") for part in config_path.parts
    ):
        raise ConfigError("refusing to load config from a secret-bearing path")
    with config_path.open("r", encoding="utf-8") as handle:
        config = json.load(handle)
    validate_config(config)
    if local_overlay:
        overlay = _read_local_overlay(local_overlay_path(config_path))
        if overlay is not None:
            config = _apply_local_overlay(config, overlay)
    return config


def assert_no_plaintext_secrets(config: Mapping[str, Any]) -> None:
    """Public assertion helper for tests and startup checks."""

    _reject_plaintext_secrets(config)
