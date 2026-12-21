"""Safety guardrails for the AI storage triage engine.

This module is deliberately dependency-free and **read-only**.  It never moves,
creates, or deletes files, and it never opens secret-bearing files.  Every scanner,
dossier builder, and quarantine executor must route path decisions through these
helpers so an LLM verdict or database row can never bypass a filesystem guardrail.

Key rules:

* Paths are normalized without resolving symlinks/junctions.
* A hard deny-list protects OS directories, VCS/SSH metadata, browser profiles,
  cloud-sync roots, and secret-bearing files.
* Reparse points (junctions/symlinks) are detected with ``os.lstat`` and are never
  followed.
* Cloud placeholders are detected from Windows file attributes and are never read.
* Text leaving the process is redacted with :func:`redact_text`.
"""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any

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
    return os.path.normcase(os.path.normpath(os.path.abspath(expanded)))


def _split_parts(normalized: str) -> tuple[str, list[str]]:
    drive, tail = os.path.splitdrive(normalized)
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
    return path_norm.startswith(root_norm + os.sep)


def _contains_sequence(parts: list[str], sequence: tuple[str, ...]) -> bool:
    size = len(sequence)
    if size == 0 or len(parts) < size:
        return False
    for index in range(len(parts) - size + 1):
        if tuple(parts[index : index + size]) == sequence:
            return True
    return False


def is_secret_path(path: str | os.PathLike[str]) -> bool:
    """Return True for files that may contain credentials (never open them)."""

    _drive, parts = _split_parts(normalize_path(path))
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
    return False


def _normalize_extra_deny(extra_deny: Iterable[str | os.PathLike[str]] | None) -> list[str]:
    if not extra_deny:
        return []
    return [normalize_path(item) for item in extra_deny]


def is_protected_path(
    path: str | os.PathLike[str],
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
) -> tuple[bool, str]:
    """Return ``(blocked, reason)`` for a hard deny-list check.

    The check is order-stable and returns a generic reason.  It never echoes file
    contents and never opens the candidate path.  ``extra_deny`` entries are
    case-insensitive directory prefixes supplied by config or the caller; they can
    only add protection, never remove it.
    """

    normalized = normalize_path(path)
    drive, parts = _split_parts(normalized)

    for root_norm in _normalize_extra_deny(extra_deny):
        if _is_at_or_below(normalized, root_norm):
            return True, "protected location: extra deny-list prefix"

    if parts and _root_component(parts) in {entry for entry, _ in _ROOT_DENY_DIRECTORIES}:
        label = dict(_ROOT_DENY_DIRECTORIES)[_root_component(parts)]
        return True, f"protected location: {label}"

    for component, label in _COMPONENT_DENY:
        if component in parts:
            return True, f"protected location: {label}"

    if any(part in _CLOUD_SYNC_ROOTS for part in parts):
        return True, "protected location: cloud sync root"

    for sequence, label in _BROWSER_SUBPATHS:
        if _contains_sequence(parts, sequence):
            return True, f"protected location: {label}"

    if is_secret_path(normalized):
        return True, "protected location: secret-bearing file"

    if is_cloud_placeholder(normalized):
        return True, "protected location: cloud placeholder"

    return False, ""


def is_safe_to_traverse(
    path: str | os.PathLike[str],
    extra_deny: Iterable[str | os.PathLike[str]] | None = None,
) -> tuple[bool, str]:
    """Combined deny-list, reparse-point, and cloud-placeholder gate.

    A path is safe only when it is not protected, not a reparse point, and not a
    cloud placeholder.  Reparse points are reported rather than followed.
    """

    blocked, reason = is_protected_path(path, extra_deny=extra_deny)
    if blocked:
        return False, reason
    if is_reparse_point(path):
        return False, "reparse point (junction/symlink); target not followed"
    if is_cloud_placeholder(path):
        return False, "cloud placeholder; content not recalled"
    return True, ""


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
    attributes = getattr(info, "st_file_attributes", 0)
    return bool(attributes & FILE_ATTRIBUTE_REPARSE_POINT) or stat.S_ISLNK(info.st_mode)


def is_cloud_placeholder(path: str | os.PathLike[str]) -> bool:
    """Detect OneDrive/Dropbox-style cloud placeholders via file attributes."""

    info = _lstat(path)
    if info is None:
        return False
    attributes = getattr(info, "st_file_attributes", 0)
    return bool(attributes & CLOUD_PLACEHOLDER_ATTRIBUTES)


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

    root_safe, _reason = is_safe_to_traverse(root, extra_deny=extra_deny)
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


def validate_config(config: Mapping[str, Any]) -> None:
    """Validate the safety-critical shape of ``triage.config.json``.

    Raises :class:`ConfigError` without echoing secret values.  Additional keys are
    allowed for forward compatibility; safety invariants are not optional.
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

    scan = config.get("scan")
    if not isinstance(scan, Mapping) or not isinstance(scan.get("roots"), list):
        raise ConfigError("scan.roots must be a JSON array")
    if scan.get("follow_reparse_points") is not False:
        raise ConfigError("scan.follow_reparse_points must be false")

    quarantine = config.get("quarantine")
    if not isinstance(quarantine, Mapping):
        raise ConfigError("quarantine section is required")
    if quarantine.get("dry_run_default") is not True:
        raise ConfigError("quarantine.dry_run_default must be true")

    deny_list = config.get("deny_list")
    if not isinstance(deny_list, Mapping) or deny_list.get("immutable") is not True:
        raise ConfigError("deny_list.immutable must be true")
    secret_files = deny_list.get("secret_files")
    if not isinstance(secret_files, list) or not all(
        isinstance(entry, str) and entry.strip() for entry in secret_files
    ):
        raise ConfigError("deny_list.secret_files must be a JSON array of strings")
    configured_secret_files = {entry.strip().casefold() for entry in secret_files}
    missing = [
        pattern
        for pattern in SECRET_FILE_FLOOR
        if pattern.casefold() not in configured_secret_files
    ]
    if missing:
        raise ConfigError(
            "deny_list.secret_files cannot remove hardcoded protections: "
            + ", ".join(missing)
        )

    _reject_plaintext_secrets(config)


def load_config(path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Load and validate config JSON without reading environment or ``.env`` files."""

    config_path = Path(path) if path is not None else Path("config/triage.config.json")
    with config_path.open("r", encoding="utf-8") as handle:
        config = json.load(handle)
    validate_config(config)
    return config


def assert_no_plaintext_secrets(config: Mapping[str, Any]) -> None:
    """Public assertion helper for tests and startup checks."""

    _reject_plaintext_secrets(config)
