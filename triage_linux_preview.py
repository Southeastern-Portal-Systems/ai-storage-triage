"""Read-only Linux preview guard for quarantine and mutation surfaces.

The Linux preview release intentionally exposes only the read-only pipeline:
``scan``, ``analyze``, ``triage``, ``preview``, ``find``, ``export-sidecar``,
and the loopback review console's read/preview endpoints.  Filesystem mutation
and executor journal commands are not enabled on POSIX until the M3 executor,
placement, and per-mutation mount-safety work is complete.

Every refusal is fail-closed: unsupported platforms are refused as well, and
Windows keeps its existing behaviour.
"""

from __future__ import annotations

import triage_platform as platform

MUTATION_DISABLED_MESSAGE = (
    "mutation is disabled in the read-only Linux preview; use scan, analyze, "
    "triage, preview, find, export-sidecar, or the loopback console"
)

#: CLI subcommands that mutate quarantine state or the filesystem.
MUTATION_COMMANDS: frozenset[str] = frozenset(
    {
        "execute",
        "rollback",
        "purge-quarantine",
        "verify-quarantine-hashes",
        "verify-quarantine-roots",
        "reconcile",
    }
)


def is_read_only_preview_host() -> bool:
    """Return true on POSIX and on unsupported hosts (fail closed)."""

    try:
        kind = platform.platform_kind()
    except platform.PlatformError:
        return True
    return kind != platform.PLATFORM_WINDOWS


def mutation_refusal_reason() -> str:
    """Return a safe refusal message when mutation is disabled, else ``""``."""

    try:
        kind = platform.platform_kind()
    except platform.PlatformError:
        return "mutation is disabled on this platform; only the read-only preview is supported"
    if kind == platform.PLATFORM_POSIX:
        return MUTATION_DISABLED_MESSAGE
    return ""


def require_mutation_allowed(operation: str = "mutation") -> None:
    """Raise ``ValueError`` before any mutation on a read-only preview host."""

    reason = mutation_refusal_reason()
    if reason:
        raise ValueError(f"{operation}: {reason}")
