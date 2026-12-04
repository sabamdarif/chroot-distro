# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""The table that turns a missing namespace into something a user can act on.

`NAMESPACE_INFO` carries, per `CLONE_NEW*` bit, what an absent namespace costs, the
kernel config option that provides it, and how to turn it on. Severity orders the
output (critical first) and picks the prefix, so adding a namespace here is a data
edit, not a code one.

Two things are deliberately absent from the table. `CLONE_NEWNS` has no entry because
it is mandatory: without it there is no isolation to describe, and the caller has
already refused. A user namespace that exists but rejects mounts inside it is not
reported as missing either, since the generic line would be a lie: the specific
`USERNS_MOUNTS_REJECTED_WARNING` replaces it, and the CLONE_NEWUSER bit is cleared
before formatting.

`kernel_config` names the option that provides a namespace, and the cgroup
namespace has none of its own: it is compiled into `CONFIG_CGROUPS`, which is
what that entry names.

Silence is the normal case: a working run prints nothing. The isolation tier is
described only by `info`, a diagnostics command, which owns that prose itself
(`commands/info._isolation_tier_status`) rather than duplicating it here.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass

from chroot_distro.message import emit_json_diagnostic
from chroot_distro.syscalls._constants import (
    CLONE_NEWCGROUP,
    CLONE_NEWIPC,
    CLONE_NEWNS,
    CLONE_NEWPID,
    CLONE_NEWUSER,
    CLONE_NEWUTS,
    NS_FILE_MAP,
)


@dataclass(frozen=True)
class NamespaceInfo:
    """Metadata about a single namespace type and its isolation role."""

    name: str
    flag_name: str
    kernel_config: str
    severity: str  # "critical", "high", "medium", "low"
    impacts: tuple[str, ...]


NAMESPACE_INFO: dict[int, NamespaceInfo] = {
    CLONE_NEWUSER: NamespaceInfo(
        name="User namespace",
        flag_name="CLONE_NEWUSER",
        kernel_config="CONFIG_USER_NS",
        severity="critical",
        impacts=(
            "Container root has real host root capabilities",
            "Files created via sudo are owned by host uid 0",
            "Capabilities inside container apply to host kernel",
        ),
    ),
    CLONE_NEWPID: NamespaceInfo(
        name="PID namespace",
        flag_name="CLONE_NEWPID",
        kernel_config="CONFIG_PID_NS",
        severity="high",
        impacts=(
            "Host processes visible inside container via /proc",
            "/proc/<pid>/root reaches the host filesystem of any listed process",
            "Container processes can send signals to host processes",
        ),
    ),
    CLONE_NEWUTS: NamespaceInfo(
        name="UTS namespace",
        flag_name="CLONE_NEWUTS",
        kernel_config="CONFIG_UTS_NS",
        severity="low",
        impacts=("Container shares host's hostname",),
    ),
    CLONE_NEWIPC: NamespaceInfo(
        name="IPC namespace",
        flag_name="CLONE_NEWIPC",
        kernel_config="CONFIG_IPC_NS",
        severity="medium",
        impacts=("Container shares host SysV IPC and POSIX message queues",),
    ),
    CLONE_NEWCGROUP: NamespaceInfo(
        name="Cgroup namespace",
        flag_name="CLONE_NEWCGROUP",
        kernel_config="CONFIG_CGROUPS",
        severity="low",
        impacts=("Container can see host cgroup hierarchy",),
    ),
}


def format_isolation_warnings(
    missing_recommended: int,
    missing_enhancements: int,
) -> list[str]:
    """Build human-readable warning lines for missing namespaces.

    Returns a list of formatted strings suitable for printing to stderr.
    The warnings are ordered by severity (critical first).
    """
    lines: list[str] = []
    severity_order = ("critical", "high", "medium", "low")
    all_missing = missing_recommended | missing_enhancements

    for severity in severity_order:
        for bit, info in NAMESPACE_INFO.items():
            if not (all_missing & bit):
                continue
            if info.severity != severity:
                continue
            prefix = "\u26a0 WARNING" if severity in ("critical", "high") else "\u2139 INFO"
            lines.append(f"{prefix}: {info.name} ({info.flag_name}) not available.")
            for impact in info.impacts:
                lines.append(f"  \u2192 {impact}")
            lines.append(f"  Kernel config: {info.kernel_config}")

    return lines


def format_isolation_summary(supported: int) -> str:
    """One-line summary of active isolation.

    Example output::

        Isolation active: mount, pid, uts, ipc | Missing: user (critical), cgroup (low)
    """
    active: list[str] = []
    missing: list[str] = []

    # The mount namespace is mandatory, so it has no NAMESPACE_INFO entry.
    if supported & CLONE_NEWNS:
        active.append("mount")

    for bit, info in NAMESPACE_INFO.items():
        ns_name = NS_FILE_MAP.get(bit, info.flag_name)
        if supported & bit:
            active.append(ns_name)
        else:
            missing.append(f"{ns_name} ({info.severity})")

    parts = [f"Isolation active: {', '.join(active) or 'none'}"]
    if missing:
        parts.append(f"Missing: {', '.join(missing)}")
    return " | ".join(parts)


def emit_isolation_warnings(
    missing_recommended: int,
    missing_enhancements: int,
    supported: int,
    *,
    userns_mounts_ok: bool = True,
) -> None:
    """Print isolation warnings and summary to stderr.

    When *userns_mounts_ok* is False the kernel supports ``CLONE_NEWUSER`` but
    rejects mounts inside a user namespace, so the generic "user namespace not
    available" line would be misleading, so it is replaced by a specific note.
    """
    enhancements = missing_enhancements
    if not userns_mounts_ok:
        # Suppress the generic "not available" line for the user namespace; the
        # namespace exists, it is the in-userns mounts that fail.
        enhancements &= ~CLONE_NEWUSER

    lines = format_isolation_warnings(missing_recommended, enhancements)
    if lines:
        text = "\n".join(lines)
        if not emit_json_diagnostic("text", text):
            sys.stderr.write(text + "\n")
    if not userns_mounts_ok and not emit_json_diagnostic("warning", USERNS_MOUNTS_REJECTED_WARNING):
        sys.stderr.write(USERNS_MOUNTS_REJECTED_WARNING + "\n")
    summary = format_isolation_summary(supported)
    if not emit_json_diagnostic("info", summary):
        sys.stderr.write(summary + "\n")


USERNS_MOUNTS_REJECTED_WARNING = (
    "⚠ WARNING: A user namespace is available but this kernel rejects "
    "mounts inside it; continuing without user-namespace isolation "
    "(capability-drop mode). Container root still maps to host root."
)
