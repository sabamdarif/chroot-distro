# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Linux kernel constants, copied from the headers that define them.

Mount and umount2 flags, clone/unshare/setns namespace flags, capability numbers,
prctl options, and the stat mode bit for a character device: architecture
independent integers, stable across kernel versions. Every block names the header
it came from, so a new value is checked against the same source rather than
guessed.

The namespace maps are here because they are part of the same table. `NS_FILE_MAP`
gives the /proc/<pid>/ns/<name> filename for a CLONE_* flag, and the two reverse
maps translate between flags and CLI-style strings, which the namespace holder's
state files still store.

Nothing here is computed. A value that needs a runtime probe belongs in the module
that probes for it.
"""

from __future__ import annotations

# mount(2) flags, from <sys/mount.h>

MS_RDONLY: int = 1
"""Mount read-only."""

MS_NOSUID: int = 2
"""Ignore set-user-ID and set-group-ID bits."""

MS_NODEV: int = 4
"""Disallow access to device special files."""

MS_NOEXEC: int = 8
"""Disallow program execution."""

MS_SYNCHRONOUS: int = 16
"""Writes are synced at once."""

MS_REMOUNT: int = 32
"""Alter flags of a mounted FS."""

MS_MANDLOCK: int = 64
"""Allow mandatory locks on an FS."""

MS_DIRSYNC: int = 128
"""Directory modifications are synchronous."""

MS_NOSYMFOLLOW: int = 256
"""Do not follow symlinks."""

MS_NOATIME: int = 1024
"""Do not update access times."""

MS_NODIRATIME: int = 2048
"""Do not update directory access times."""

MS_BIND: int = 4096
"""Bind mount."""

MS_REC: int = 16384
"""Recursive (used with MS_BIND and propagation flags)."""

MS_PRIVATE: int = 1 << 18
"""Make mount private (no propagation)."""

MS_SLAVE: int = 1 << 19
"""Make mount a slave (receives propagation)."""

MS_SHARED: int = 1 << 20
"""Make mount shared (propagates events)."""

MS_RELATIME: int = 1 << 21
"""Update atime relative to mtime/ctime."""

MS_I_VERSION: int = 1 << 23
"""Update inode I_version field."""

MS_LAZYTIME: int = 1 << 25
"""Update the in-memory timestamps only, deferring disk writes."""

# umount2(2) flags, from <sys/mount.h>

MNT_FORCE: int = 1
"""Force unmount (abort pending requests)."""

MNT_DETACH: int = 2
"""Lazy unmount (disconnect from hierarchy, clean up when last ref drops)."""

# clone / unshare / setns namespace flags, from <linux/sched.h>

CLONE_NEWTIME: int = 0x00000080
"""New time namespace."""

CLONE_NEWNS: int = 0x00020000
"""New mount namespace."""

CLONE_NEWCGROUP: int = 0x02000000
"""New cgroup namespace."""

CLONE_NEWUTS: int = 0x04000000
"""New UTS namespace (hostname, domainname)."""

CLONE_NEWIPC: int = 0x08000000
"""New IPC namespace."""

CLONE_NEWUSER: int = 0x10000000
"""New user namespace."""

CLONE_NEWPID: int = 0x20000000
"""New PID namespace."""

CLONE_NEWNET: int = 0x40000000
"""New network namespace."""

# Mapping from CLONE_* flags to /proc/<pid>/ns/<name> filenames

NS_FILE_MAP: dict[int, str] = {
    CLONE_NEWNS: "mnt",
    CLONE_NEWUTS: "uts",
    CLONE_NEWIPC: "ipc",
    CLONE_NEWPID: "pid",
    CLONE_NEWNET: "net",
    CLONE_NEWUSER: "user",
    CLONE_NEWCGROUP: "cgroup",
    CLONE_NEWTIME: "time",
}

# Reverse map: "--mount" / "-m" → CLONE_NEWNS  (for backward compat with
# holder state files that store namespace flags as CLI-style strings).
_CLI_FLAG_TO_CLONE: dict[str, int] = {
    "--mount": CLONE_NEWNS,
    "--uts": CLONE_NEWUTS,
    "--ipc": CLONE_NEWIPC,
    "--pid": CLONE_NEWPID,
    "--net": CLONE_NEWNET,
    "--user": CLONE_NEWUSER,
    "--cgroup": CLONE_NEWCGROUP,
    # Short forms (nsenter style)
    "-m": CLONE_NEWNS,
    "-u": CLONE_NEWUTS,
    "-i": CLONE_NEWIPC,
    "-p": CLONE_NEWPID,
    "-n": CLONE_NEWNET,
    "-U": CLONE_NEWUSER,
    "-C": CLONE_NEWCGROUP,
}

# Reverse: CLONE_* → long CLI flag (for writing state files / debug output).
_CLONE_TO_CLI_FLAG: dict[int, str] = {
    CLONE_NEWNS: "--mount",
    CLONE_NEWUTS: "--uts",
    CLONE_NEWIPC: "--ipc",
    CLONE_NEWPID: "--pid",
    CLONE_NEWNET: "--net",
    CLONE_NEWUSER: "--user",
    CLONE_NEWCGROUP: "--cgroup",
}

# stat(2) mode flag for character devices, from <sys/stat.h>

S_IFCHR: int = 0o020000
"""Character device."""

# Linux capabilities, from <linux/capability.h>

CAP_DAC_OVERRIDE: int = 1
"""Override file DAC (read/write/execute) permission checks."""

CAP_SETGID: int = 6
"""Allow setgid(2) and supplementary group manipulation."""

CAP_SETUID: int = 7
"""Allow setuid(2)."""

CAP_SYS_CHROOT: int = 18
"""Allow chroot(2)."""

CAP_SYS_ADMIN: int = 21
"""General sysadmin capability (mount, namespaces, etc.)."""

CAP_MKNOD: int = 27
"""Allow mknod(2)."""

CAP_CHOWN: int = 0
"""Allow chown(2) on files the guest does not otherwise own."""

CAP_FOWNER: int = 3
"""Override permission checks on files already owned."""

CAP_FSETID: int = 4
"""Set the setgid bit on files the guest does not own."""

CAP_KILL: int = 5
"""Send signals to processes the guest does not otherwise own."""

CAP_SETPCAP: int = 8
"""Transfer capabilities between the permitted and inheritable sets."""

CAP_NET_BIND_SERVICE: int = 10
"""Bind to ports below 1024."""

CAP_NET_RAW: int = 13
"""Raw sockets: ping, traceroute."""

CAP_AUDIT_WRITE: int = 29
"""Write to the kernel audit log."""

CAP_SETFCAP: int = 31
"""Set file capabilities."""

CAP_SYS_MODULE: int = 16
"""Allow loading/unloading kernel modules."""

CAP_SYS_RAWIO: int = 17
"""Allow raw I/O port access."""

CAP_SYS_PTRACE: int = 19
"""Allow ptrace and process_vm_readv/writev on arbitrary processes."""

CAP_SYS_BOOT: int = 22
"""Allow reboot(2) and kexec_load(2)."""

CAP_MAC_OVERRIDE: int = 32
"""Override Mandatory Access Control (e.g. SELinux)."""

CAP_MAC_ADMIN: int = 33
"""Allow MAC configuration changes."""

PR_CAPBSET_READ: int = 23
"""Read a capability from the bounding set."""

PR_CAPBSET_DROP: int = 24
"""Drop a capability from the bounding set (irreversible)."""

# prctl(2) constants, from <linux/prctl.h>

PR_SET_PDEATHSIG: int = 1
"""Set the signal delivered when the creating thread exits."""

PR_SET_DUMPABLE: int = 4
PR_GET_SECUREBITS: int = 27
PR_SET_SECUREBITS: int = 28
PR_SET_CHILD_SUBREAPER: int = 36
SECBIT_NO_SETUID_FIXUP: int = 1 << 2

PR_SET_NO_NEW_PRIVS: int = 38
"""Stop setuid binaries from granting privileges on exec (runc's no_new_privileges)."""

PR_CAP_AMBIENT: int = 47
"""Ambient capability operations."""

PR_CAP_AMBIENT_CLEAR_ALL: int = 4
"""Clear the whole ambient capability set."""

PR_SET_SECCOMP: int = 22
"""Install a seccomp filter (mode in the first argument)."""

SECCOMP_MODE_FILTER: int = 2
"""Filter mode for ``prctl(PR_SET_SECCOMP, ...)``."""

# seccomp filter return actions, from <linux/seccomp.h>.
SECCOMP_RET_ERRNO: int = 0x00050000
"""Deny the syscall and return an errno to the caller."""

SECCOMP_RET_ALLOW: int = 0x7FFF0000
"""Allow the syscall through."""

# Classic BPF opcodes used to build a seccomp program, from
# <linux/bpf_common.h>: LD|W|ABS loads a u32 at the given offset, JMP|JEQ|K
# compares it to a constant, RET|K returns a constant action.
BPF_LD_W_ABS: int = 0x20
BPF_JMP_JEQ_K: int = 0x15
BPF_RET_K: int = 0x06


def cli_flags_to_bitmask(flags: list[str]) -> int:
    """Convert a list of CLI-style namespace flags to a CLONE_* bitmask.

    Ignores unrecognised flags (e.g. ``"--fork"``) so the caller can pass
    the raw contents of a holder state file.

    >>> cli_flags_to_bitmask(["--mount", "--pid", "--uts", "--ipc"])
    ... == CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC
    True
    """
    mask = 0
    for flag in flags:
        clone_bit = _CLI_FLAG_TO_CLONE.get(flag)
        if clone_bit is not None:
            mask |= clone_bit
    return mask


def bitmask_to_cli_flags(mask: int) -> list[str]:
    """Convert a CLONE_* bitmask to a sorted list of long CLI flags.

    >>> bitmask_to_cli_flags(CLONE_NEWNS | CLONE_NEWPID)
    ['--mount', '--pid']
    """
    return sorted(
        (flag for bit, flag in _CLONE_TO_CLI_FLAG.items() if mask & bit),
        key=lambda f: f,
    )
