"""Pure path, deny-list and platform-normalisation definitions.

Split out of :mod:`triage_guardrails` in M2 remediation slice R0 (finding M2.9)
purely to keep that module under its size limit.  Every name here is re-exported
by :mod:`triage_guardrails`, so callers, ``mock.patch`` targets and tests still
reach them through that module, and this module never imports it back.

Definitions and pure string work only: nothing here imports
:mod:`triage_guardrails`, opens a file, or calls ``stat``, ``lstat`` or
``scandir``.
"""

from __future__ import annotations

import fnmatch
import ntpath
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import triage_platform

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


def _has_short_name_component(normalized: str) -> bool:
    return re.search(r"~\d", normalized) is not None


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


def _path_prefixes(path: str) -> list[str]:
    target = Path(path)
    return [str(prefix) for prefix in reversed((target, *target.parents))]
