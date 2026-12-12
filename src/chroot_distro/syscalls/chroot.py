# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Enter a chroot and become the target identity, in place of the chroot binary.

Three entry points, differing only in what the caller wants back.
`enter_chroot` acts on the *current* process, so the caller is one that is about
to exec or exit. `chroot_and_run` supervises a foreground command or forks one
with captured output, leaving the parent free to tear the mounts down.
`spawn_detached` forks a child meant to outlive this process.

The foreground PTY relay writes guest bytes to fd 1. It restores the terminal
and closes the master before the final wait, and relays termination signals
until it reaps the child. It reports stdout failures after cleanup.

After chroot, reset cwd to / and restore mapped IDs if needed. Set up the
keyring and drop capabilities while still privileged, then set supplementary
groups, GID and UID before entering the workdir with the guest's credentials.

Nothing here is handed a command line to a helper binary: a caller describes a
chroot and this file enters it in the process it already has, which is what keeps
the `chroot /proc/1/root` escape closed and what lets a build step or an isolation
holder be forked the same way.

`_join_session_keyring` asks for a fresh guest session keyring. Some Android
kernels search both the process's session and its UID's user-session keyring
for v1 fscrypt keys. When the filesystem itself has no active key, look for
the matching key in Android's filesystem keyring under either session.
If Android denies the policy query, use the named ring when the rootfs is
encrypted and the filesystem lacks the fscrypt key status ioctl. If Android
denies both queries, require a legacy fscrypt logon key in the named ring.
Linking that ring lets Android remove the key while the guest is running.

The guest waits at a startup gate when login or run needs to publish a session.
Temporary startup descriptors close before exec, including on cancellation.
`spawn_detached` preserves only its standard streams and descriptors explicitly
requested through `keep_fds`. Session state stays in the host.

Guest execs on Termux call bionic directly so the host's preloaded termux-exec
cannot rewrite guest paths. `_try_exec` can still retry through the binary's own
PT_INTERP when execve fails with ENOENT or EACCES and both files exist.
"""

from __future__ import annotations

import contextlib
import ctypes
import enum
import errno
import fcntl
import functools
import logging
import os
import re
import select
import signal
import struct
import subprocess
import sys
import time
import typing

from chroot_distro.constants import IS_TERMUX
from chroot_distro.syscalls._constants import PR_SET_NO_NEW_PRIVS
from chroot_distro.syscalls._libc import check_syscall, get_libc, libc_prctl, syscall_libc
from chroot_distro.syscalls.capabilities import clear_ambient_caps, drop_bounding_caps
from chroot_distro.syscalls.launch_gate import LaunchGate, reap_cancelled_launch
from chroot_distro.syscalls.seccomp import install_guest_filter, should_install_seccomp

log = logging.getLogger(__name__)

# ioctl request code to acquire a controlling terminal (standard on all Linux).
_TIOCSCTTY = 0x540E
# Terminal window-size ioctls.
_TIOCGWINSZ = 0x5413
_TIOCSWINSZ = 0x5414

# close_range(2) is in the architecture-synchronised range (>= 424), so one
# number serves every arch, like idmap's.
__NR_CLOSE_RANGE = 436
# close_range takes unsigned ints; the whole table is 3..UINT_MAX.
_FD_MAX = 0xFFFFFFFF

# How long a child gets to react to a relayed signal before the caller's
# escalation (the session sweep) runs; matches kill.py's SIGTERM grace.
_ESCALATE_GRACE_SECS = 1.0
_RELAY_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
# Idle poll interval for the pty relay and the child waits.
_COPY_POLL_SECS = 0.2


@functools.lru_cache(maxsize=1)
def _close_range_available() -> bool:
    """Whether close_range(2) works here (Linux 5.9+, not old Android)."""
    import ctypes
    import errno

    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    ctypes.set_errno(0)
    # Probe with an empty range above the stdio descriptors: [2,2] would
    # close fd 2 itself, and in a forked child that is the PTY the whole
    # session talks through.
    result = libc.syscall(__NR_CLOSE_RANGE, _FD_MAX, _FD_MAX, 0)
    return not (result == -1 and ctypes.get_errno() in (errno.ENOSYS, errno.EPERM))


def _close_fds_above(keep: typing.Iterable[int]) -> None:
    """Close every descriptor above 2 except those in *keep*.

    Runs in a forked child, before the guest setup: a descriptor the exec does
    not need still names a host file (the holder's go-pipe, a PTY master), and
    holding it across the exec is the breakout shape CVE-2024-21626 fixed in
    runc. close_range(2) closes the gaps around kept descriptors. Older kernels use a
    /proc/self/fd walk, and an fstat scan capped at 1024 for a kernel with no
    visible /proc, where the fd table beyond that is host policy, not this
    program's.
    """
    import ctypes

    kept = {fd for fd in keep if fd > 2}
    if _close_range_available():
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        first = 3
        for end in [*sorted(kept), _FD_MAX + 1]:
            if first < end:
                with contextlib.suppress(OSError):
                    libc.syscall(__NR_CLOSE_RANGE, first, end - 1, 0)
            first = end + 1
        return

    try:
        names = os.listdir("/proc/self/fd")
    except OSError:
        for fd in range(3, 1024):
            if fd in kept:
                continue
            try:
                os.fstat(fd)
            except OSError:
                continue
            with contextlib.suppress(OSError):
                os.close(fd)
        return

    for name in names:
        if not name.isdigit():
            continue
        fd = int(name)
        if fd > 2 and fd not in kept:
            with contextlib.suppress(OSError):
                os.close(fd)


# Linux syscall numbers for keyctl(2) and request_key(2), respectively.
_KEY_SYSCALLS = {
    "x86_64": (250, 249),
    "i686": (288, 287),
    "arm": (311, 310),
    "aarch64": (219, 218),
    "riscv64": (219, 218),
}
KEYCTL_JOIN_SESSION_KEYRING = 1
KEYCTL_DESCRIBE = 6
KEYCTL_LINK = 8
KEYCTL_UNLINK = 9
KEYCTL_SEARCH = 10
KEYCTL_READ = 11
KEY_SPEC_PROCESS_KEYRING = -2
KEY_SPEC_SESSION_KEYRING = -3

_FS_IOC_GET_ENCRYPTION_POLICY = 0x400C6615
_FS_IOC_GET_ENCRYPTION_KEY_STATUS = 0xC080661A
_FS_IOC_GETFLAGS = 0x80006601 | (struct.calcsize("l") << 16)
_FS_ENCRYPT_FL = 0x800
_FSCRYPT_POLICY_V1 = 0
_FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR = 1
_FSCRYPT_KEY_STATUS_PRESENT = 2
# Expose the specifier type, v1 descriptor and status in Linux's fscrypt_get_key_status_arg.
_FSCRYPT_KEY_STATUS_ARG = struct.Struct("=I4x8s48xI60x")

_TRUTHY_ENV = frozenset({"1", "true", "yes", "on"})


def should_set_no_new_privs() -> bool:
    """Return True when ``CD_NO_NEW_PRIVS=1`` asks for the prctl."""
    return os.environ.get("CD_NO_NEW_PRIVS", "").strip().lower() in _TRUTHY_ENV


def _set_no_new_privs() -> None:
    """Set PR_SET_NO_NEW_PRIVS so a guest setuid binary cannot elevate.

    Off by default on purpose: it breaks sudo, su and setuid ping inside the
    guest, and a distro-in-a-chroot that cannot run those is a support trap.
    """
    check_syscall(libc_prctl(PR_SET_NO_NEW_PRIVS, 1), "prctl(PR_SET_NO_NEW_PRIVS)")


class _KeyringLookup(enum.Enum):
    BY_NAME = enum.auto()
    REQUIRE_LOGON_KEY = enum.auto()


def _encrypted_rootfs_lookup(fd: int) -> _KeyringLookup | None:
    """Choose how to verify the ring when Android hides the rootfs policy."""
    flags = bytearray(4)
    fcntl.ioctl(fd, _FS_IOC_GETFLAGS, flags)
    if not (int.from_bytes(flags, sys.byteorder) & _FS_ENCRYPT_FL):
        return None
    try:
        fcntl.ioctl(fd, _FS_IOC_GET_ENCRYPTION_KEY_STATUS, 0)
    except PermissionError:
        return _KeyringLookup.REQUIRE_LOGON_KEY
    except OSError as exc:
        if exc.errno == errno.ENOTTY:
            return _KeyringLookup.BY_NAME
    return None


def _legacy_fscrypt_descriptor() -> bytes | _KeyringLookup | None:
    """Return the v1 descriptor or fallback lookup to use for this rootfs."""
    policy = bytearray(12)
    try:
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            try:
                fcntl.ioctl(fd, _FS_IOC_GET_ENCRYPTION_POLICY, policy)
            except PermissionError:
                override = os.environ.get("CD_ANDROID_FSCRYPT_KEYRING")
                if override == "1":
                    return _KeyringLookup.BY_NAME
                if override is None:
                    return _encrypted_rootfs_lookup(fd)
                return None
            if policy[0] != _FSCRYPT_POLICY_V1:
                return None
            descriptor = policy[4:]
            status = bytearray(_FSCRYPT_KEY_STATUS_ARG.pack(_FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR, descriptor, 0))
            try:
                fcntl.ioctl(fd, _FS_IOC_GET_ENCRYPTION_KEY_STATUS, status)
            except OSError as exc:
                log.debug("could not query the rootfs filesystem key: %s", exc)
            else:
                if _FSCRYPT_KEY_STATUS_ARG.unpack(status)[2] == _FSCRYPT_KEY_STATUS_PRESENT:
                    return None
            return descriptor.hex().encode("ascii")
        finally:
            os.close(fd)
    except OSError as exc:
        log.debug("could not read rootfs fscrypt policy: %s", exc)
    return None


def _contains_fscrypt_logon_key(keyctl: typing.Callable[..., int], keyring: int) -> bool:
    """Inspect member IDs and descriptions. Only the ring itself is read."""
    ring = ctypes.c_int(keyring)
    size = keyctl(KEYCTL_READ, ring, None, 0)
    if not 0 < size <= 1024 * 1024 or size % 4:
        return False
    members = (ctypes.c_int32 * (size // 4))()
    used = keyctl(KEYCTL_READ, ring, members, size)
    if not 0 < used <= size or used % 4:
        return False
    description = ctypes.create_string_buffer(128)
    for member in members[: used // 4]:
        length = keyctl(KEYCTL_DESCRIBE, ctypes.c_int(member), description, len(description))
        if 0 < length <= len(description) and re.fullmatch(
            rb"logon;[0-9]+;[0-9]+;[0-9a-fA-F]+;(?:ext4|f2fs|fscrypt):[0-9a-fA-F]{16}", description.value
        ):
            return True
    return False


def _find_legacy_fscrypt_keyring(
    keyctl: typing.Callable[..., int], descriptor: bytes | _KeyringLookup, *, request_key_nr: int | None = None
) -> int | None:
    """A null request_key callout searches subscribed rings without starting a userspace helper."""
    for name in (b"fscrypt", b"e4crypt"):
        if request_key_nr is None:
            keyring = keyctl(
                KEYCTL_SEARCH,
                ctypes.c_int(KEY_SPEC_SESSION_KEYRING),
                ctypes.c_char_p(b"keyring"),
                ctypes.c_char_p(name),
                ctypes.c_int(0),
            )
        else:
            keyring = syscall_libc().syscall(ctypes.c_long(request_key_nr), b"keyring", name, None, 0)
        if keyring < 0:
            continue
        if descriptor is _KeyringLookup.BY_NAME:
            return keyring
        if descriptor is _KeyringLookup.REQUIRE_LOGON_KEY:
            if _contains_fscrypt_logon_key(keyctl, keyring):
                return keyring
            continue
        for prefix in (b"ext4:", b"f2fs:", b"fscrypt:"):
            key = keyctl(
                KEYCTL_SEARCH,
                ctypes.c_int(keyring),
                ctypes.c_char_p(b"logon"),
                ctypes.c_char_p(prefix + descriptor),
                ctypes.c_int(0),
            )
            if key > 0:
                return keyring
    return None


def _transfer_legacy_fscrypt_keyring(keyctl: typing.Callable[..., int], keyring: int) -> None:
    """Keep possession of Android's keyring across the anonymous session join."""
    android_ring = ctypes.c_int(keyring)
    process_ring = ctypes.c_int(KEY_SPEC_PROCESS_KEYRING)
    check_syscall(keyctl(KEYCTL_LINK, android_ring, process_ring), "keyctl KEYCTL_LINK to process keyring")
    try:
        session = keyctl(KEYCTL_JOIN_SESSION_KEYRING, ctypes.c_char_p(None))
        check_syscall(session, "keyctl KEYCTL_JOIN_SESSION_KEYRING")
        check_syscall(
            keyctl(KEYCTL_LINK, android_ring, ctypes.c_int(session)), "keyctl KEYCTL_LINK to guest session keyring"
        )
    finally:
        check_syscall(keyctl(KEYCTL_UNLINK, android_ring, process_ring), "keyctl KEYCTL_UNLINK from process keyring")


def _join_session_keyring() -> None:
    """Leave the inherited session keyring before the guest can execute."""
    from chroot_distro.arch import get_device_cpu_arch

    arch = get_device_cpu_arch()
    if IS_TERMUX and ctypes.sizeof(ctypes.c_void_p) == 4:
        arch = {"aarch64": "arm", "x86_64": "i686"}.get(arch, arch)
    numbers = _KEY_SYSCALLS.get(arch)
    if numbers is None:
        log.debug("no keyctl syscall number for arch, keeping inherited keyring")
        return
    libc = syscall_libc()
    keyctl_nr, request_key_nr = numbers

    def keyctl(command: int, *args: object) -> int:
        return int(libc.syscall(ctypes.c_long(keyctl_nr), ctypes.c_int(command), *args))

    descriptor = _legacy_fscrypt_descriptor() if IS_TERMUX else None
    if descriptor is not None:
        keyring = _find_legacy_fscrypt_keyring(keyctl, descriptor)
        if keyring is None:
            keyring = _find_legacy_fscrypt_keyring(keyctl, descriptor, request_key_nr=request_key_nr)
        if keyring is not None:
            _transfer_legacy_fscrypt_keyring(keyctl, keyring)
            return
        if descriptor is _KeyringLookup.BY_NAME and os.environ.get("CD_ANDROID_FSCRYPT_KEYRING") == "1":
            raise OSError(
                errno.ENOKEY, "Android denied the fscrypt policy query and neither fscrypt nor e4crypt is accessible"
            )

    try:
        result = keyctl(KEYCTL_JOIN_SESSION_KEYRING, ctypes.c_char_p(None))
        check_syscall(result, "keyctl KEYCTL_JOIN_SESSION_KEYRING")
    except OSError as exc:
        log.debug("fresh session keyring unavailable, keeping inherited: %s", exc)


def _apply_guest_privileges(*, drop_caps: bool, no_new_privs: bool = False) -> None:
    from chroot_distro.message import warn

    if no_new_privs or should_set_no_new_privs():
        _set_no_new_privs()
    if drop_caps:
        for failure in drop_bounding_caps():
            warn(failure)
        if not clear_ambient_caps():
            warn("Could not clear ambient capabilities.")
    if should_install_seccomp() and not install_guest_filter():
        warn("Could not install the guest seccomp filter. Running without the chroot-distro filter.")


def enter_chroot(
    rootfs: str,
    *,
    uid: int | None = None,
    gid: int | None = None,
    groups: list[int] | None = None,
    workdir: str = "/",
    fallback_workdir: str | None = None,
    drop_caps: bool = False,
    no_new_privs: bool = False,
    regain_ids: bool = False,
    expected_root: tuple[int, int] | None = None,
) -> None:
    """Chroot into *rootfs* and take on the target identity, without exec'ing.

    The current process is left inside the new root, so the caller is a process
    that is about to exec or exit. Reset cwd immediately after chroot, then
    setgroups before setgid before setuid. Enter the workdir with the final
    identity. A capability drop belongs before the identity change, while the process
    still has the privilege to make it, and so does the fresh session keyring.

    *regain_ids* is for a process that entered a mapped user namespace with
    setns(2): the re-assert happens after the chroot, because the mapped
    (subordinate) id cannot necessarily traverse the rootfs path (a 0700 or
    0750 $HOME prefix), and before the capability drop, because setresuid(2)
    back into the map's range needs CAP_SETUID. A process that created its own
    user namespace is already mapped and leaves this off.
    """
    # Inside the chroot dlopen cannot reach the host's libc (bionic lives
    # outside the guest root), so the handle must exist before chroot(2).
    get_libc()
    os.chroot(rootfs)
    os.chdir("/")
    if expected_root is not None:
        info = os.stat("/")
        if (info.st_dev, info.st_ino) != expected_root:
            raise OSError(errno.ESTALE, "container root changed during startup")

    if regain_ids:
        from chroot_distro.syscalls.nsenter import _regain_mapped_root

        _regain_mapped_root()

    _join_session_keyring()

    _apply_guest_privileges(drop_caps=drop_caps, no_new_privs=no_new_privs)

    if groups is not None:
        os.setgroups(groups)
    if gid is not None:
        os.setgid(gid)
    if uid is not None:
        os.setuid(uid)

    if workdir != "/":
        try:
            os.chdir(workdir)
        except OSError:
            if fallback_workdir is None:
                raise
            if fallback_workdir not in ("/", workdir):
                with contextlib.suppress(OSError):
                    os.chdir(fallback_workdir)


def chroot_and_run(
    rootfs: str,
    command: list[str],
    *,
    env: dict[str, str] | None = None,
    uid: int | None = None,
    gid: int | None = None,
    groups: list[int] | None = None,
    workdir: str = "/",
    fallback_workdir: str | None = None,
    capture_output: bool = False,
    text: bool = False,
    timeout: int | None = None,
    drop_caps: bool = False,
    no_new_privs: bool = False,
    escalate: typing.Callable[[], None] | None = None,
    on_ready: typing.Callable[[int], None] | None = None,
    expected_root: tuple[int, int] | None = None,
) -> subprocess.CompletedProcess:
    """Fork, chroot, exec command, and capture output.

    Returns a :class:`subprocess.CompletedProcess` with captured
    stdout/stderr when *capture_output* is True.

    Parameters
    ----------
    rootfs:
        Path to the container's root filesystem.
    command:
        Command and arguments to execute inside the chroot.
    env:
        Environment variables for the child process.
    uid, gid, groups:
        User, group, and supplementary groups for the child.
    workdir:
        Working directory inside the chroot.
    capture_output:
        If True, capture stdout/stderr via pipes.
    text:
        If True, decode stdout/stderr as UTF-8.
    timeout:
        Maximum seconds to wait for the child.  ``None`` means wait
        indefinitely.
    escalate:
        Zero-argument callback run once when the child outlives a relayed
        signal by :data:`_ESCALATE_GRACE_SECS`, for a caller that can force
        the session down (the login's rootfs sweep).  ``None`` keeps the
        plain wait.

    Returns
    -------
    subprocess.CompletedProcess
        The result of the command execution.
    """
    import subprocess

    def _launch(ready: typing.Callable[[], None] | None = None) -> None:
        enter_chroot(
            rootfs,
            uid=uid,
            gid=gid,
            groups=groups,
            workdir=workdir,
            fallback_workdir=fallback_workdir,
            drop_caps=drop_caps,
            no_new_privs=no_new_privs,
            expected_root=expected_root,
        )
        if ready is not None:
            ready()
        _try_exec(command, env if env is not None else dict(os.environ))

    if not capture_output:
        from chroot_distro.syscalls.foreground import run_foreground

        returncode = run_foreground(_launch, timeout=timeout, escalate=escalate, on_ready=on_ready)
        return subprocess.CompletedProcess(args=command, returncode=returncode)

    stdout_r, stdout_w = os.pipe()
    stderr_r, stderr_w = os.pipe()
    try:
        child_pid = os.fork()
    except BaseException:
        for fd in (stdout_r, stdout_w, stderr_r, stderr_w):
            os.close(fd)
        raise

    if child_pid == 0:
        try:
            os.setsid()
            os.close(stdout_r)
            os.close(stderr_r)
            os.dup2(stdout_w, 1)
            os.dup2(stderr_w, 2)
            os.close(stdout_w)
            os.close(stderr_w)
            _close_fds_above(())
            _launch()
        except Exception as exc:
            _report_guest_launch_failure(exc)
        os._exit(127)

    os.close(stdout_w)
    os.close(stderr_w)
    stdout_data = _read_all(stdout_r)
    stderr_data = _read_all(stderr_r)
    os.close(stdout_r)
    os.close(stderr_r)
    returncode = _wait_for_child_with_signals(child_pid, timeout=timeout, escalate=escalate)

    if text:
        stdout_out: str | bytes = stdout_data.decode("utf-8", errors="replace")
        stderr_out: str | bytes = stderr_data.decode("utf-8", errors="replace")
    else:
        stdout_out = stdout_data
        stderr_out = stderr_data

    return subprocess.CompletedProcess(
        args=command,
        returncode=returncode,
        stdout=stdout_out,
        stderr=stderr_out,
    )


class DetachedLaunchError(OSError):
    """The launcher reported that the guest could not reach exec."""


def spawn_detached(
    command: list[str],
    *,
    env: dict[str, str] | None = None,
    stdin_fd: int,
    stdout_fd: int,
    stderr_fd: int,
    keep_fds: tuple[int, ...] = (),
    enter_namespaces: typing.Callable[[], None] | None = None,
    fork_for_pid: bool = False,
    setup: typing.Callable[[], None] | None = None,
    on_ready: typing.Callable[[int], None] | None = None,
) -> int:
    """Start a command in its own session and return its host-visible PID.

    The launcher enters namespaces before a PID fork, since setns only moves
    children into a PID namespace. The command retains the chosen descriptors.
    A close-on-exec pipe reports ordinary failures in setup or exec.
    """
    with contextlib.ExitStack() as stack:
        gate = LaunchGate() if on_ready is not None else None
        if gate is not None:
            stack.callback(gate.close)
        status_r, status_w = os.pipe()
        stack.callback(os.close, status_r)
        pid_r, pid_w = -1, -1
        try:
            if fork_for_pid:
                pid_r, pid_w = os.pipe()
                stack.callback(os.close, pid_r)
            launcher_pid = os.fork()
        except BaseException:
            os.close(status_w)
            if pid_w >= 0:
                os.close(pid_w)
            raise

        if launcher_pid == 0:
            try:
                os.close(status_r)
                if pid_r >= 0:
                    os.close(pid_r)
                if status_w <= 2:
                    status_w = fcntl.fcntl(status_w, fcntl.F_DUPFD_CLOEXEC, 3)
                if 0 <= pid_w <= 2:
                    pid_w = fcntl.fcntl(pid_w, fcntl.F_DUPFD_CLOEXEC, 3)
                stdio: tuple[int, ...] = (stdin_fd, stdout_fd, stderr_fd)
                if any(fd <= 2 for fd in stdio):
                    stdio = tuple(fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3) for fd in stdio)
                for target, fd in enumerate(stdio):
                    os.dup2(fd, target)
                gate_fds = gate.child_end() if gate is not None else ()
                _close_fds_above((*keep_fds, *gate_fds, status_w, pid_w))
                if enter_namespaces is not None:
                    enter_namespaces()
                if fork_for_pid:
                    guest_pid = os.fork()
                    if guest_pid:
                        os.write(pid_w, str(guest_pid).encode("ascii"))
                        os._exit(0)
                    os.close(pid_w)
                os.setsid()
                for fd in keep_fds:
                    os.set_inheritable(fd, True)
                host_pid = int(os.readlink("/proc/self")) if gate is not None else 0
                if setup is not None:
                    setup()
                if gate is not None:
                    gate.ready(host_pid)
                _try_exec(command, env if env is not None else dict(os.environ))
            except BaseException as exc:
                detail = (str(exc) or type(exc).__name__).encode("utf-8", errors="backslashreplace")[:1024]
                with contextlib.suppress(OSError):
                    os.write(status_w, detail)
                _report_guest_launch_failure(exc)
                os._exit(127)

        os.close(status_w)
        if fork_for_pid:
            os.close(pid_w)
            pid_bytes = _read_all(pid_r)
            _, launcher_status = os.waitpid(launcher_pid, 0)
            guest_pid = int(pid_bytes) if launcher_status == 0 and pid_bytes.isdigit() else 0
        else:
            guest_pid = launcher_pid

        ready = True
        if gate is not None and on_ready is not None:
            def publish(pid: int) -> None:
                if pid != guest_pid:
                    raise OSError(errno.EIO, "guest PID did not match the launcher")
                on_ready(pid)

            try:
                ready = gate.commit(publish) if guest_pid else False
            except BaseException:
                if not fork_for_pid:
                    reap_cancelled_launch(launcher_pid)
                raise
        error = _read_all(status_r)
        if error or not guest_pid or not ready:
            if not fork_for_pid:
                os.waitpid(launcher_pid, 0)
            raise DetachedLaunchError(errno.EIO, error.decode("utf-8", errors="replace") or "guest startup failed")
        return guest_pid


def _copy_terminal_size(src_fd: int, dst_fd: int) -> None:
    """Copy the terminal window size from *src_fd* to *dst_fd*."""
    with contextlib.suppress(OSError):
        winsize = fcntl.ioctl(src_fd, _TIOCGWINSZ, b"\x00" * 8)
        fcntl.ioctl(dst_fd, _TIOCSWINSZ, winsize)


def _setup_child_pty(master_fd: int, slave_fd: int) -> None:
    """Set up the child side of a PTY pair as the controlling terminal.

    Called in the forked child *before* chroot/exec:
    1. Close the master (parent keeps it), when this child inherited one.
    2. ``setsid()`` to become session leader.
    3. ``TIOCSCTTY`` on the slave to make it the controlling terminal.
    4. Dup the slave to stdin/stdout/stderr.
    """
    if master_fd >= 0:
        os.close(master_fd)
    os.setsid()
    with contextlib.suppress(OSError):
        fcntl.ioctl(slave_fd, _TIOCSCTTY, 0)
    os.dup2(slave_fd, 0)
    os.dup2(slave_fd, 1)
    os.dup2(slave_fd, 2)
    if slave_fd > 2:
        os.close(slave_fd)


class _StuckSignalEscalation:
    """Force a wait to end when the child outlives a relayed signal.

    A child may ignore a relayed signal. Once the first signal's grace expires,
    *callback* runs once while the child is still waitable.
    """

    def __init__(self, signals: list[float], callback: typing.Callable[[], None]) -> None:
        self.signals = signals
        self.callback = callback
        self.done = False

    def check(self) -> None:
        if self.done or not self.signals:
            return
        if time.monotonic() - self.signals[0] < _ESCALATE_GRACE_SECS:
            return
        self.done = True
        self.callback()


def _signal_child(child_pid: int, signum: int) -> None:
    """Signal a child's process group, or the child alone when it leads none.

    A pty child is a session leader, so its pid is its group id and the group
    signal reaches a foreground GUI session along with it. A child that never
    called setsid shares this process's group, and a pid can only lead the
    group named after it, so for that child killpg is an ESRCH and the signal
    would be dropped instead of relayed.
    """
    try:
        os.killpg(child_pid, signum)
    except ProcessLookupError:
        with contextlib.suppress(ProcessLookupError):
            os.kill(child_pid, signum)


class PtyOutputError(OSError):
    """Writing guest PTY output to stdout failed."""


def _pty_relay(
    master_fd: int,
    child_pid: int,
    *,
    timeout: int | None = None,
    escalate: typing.Callable[[], None] | None = None,
    supervised: bool = False,
    restore_sigmask: typing.Iterable[int] | None = None,
) -> int:
    """Relay data between the original terminal and the PTY master.

    Sets stdin to raw mode so control characters (Ctrl-C, Ctrl-Z, etc.)
    are forwarded verbatim through the PTY to the child. Handles
    SIGWINCH to keep the child's terminal size in sync.

    *escalate* is the caller's force-exit: when a relayed signal leaves the
    child alive past the grace period, it runs once so the wait can end
    (see :class:`_StuckSignalEscalation`).

    Returns the child's exit code.
    """
    import termios
    import tty

    exit_code: int | None = None
    waiting = False
    deferred_signals: list[int] = []
    terminal_active = True
    signal_times: list[float] = []
    if escalate is None and not supervised:
        escalate = functools.partial(_signal_child, child_pid, signal.SIGKILL)
    escalation = _StuckSignalEscalation(signal_times, escalate) if escalate is not None else None

    def _on_winsize(_signum: int, _frame: object) -> None:
        if terminal_active:
            _copy_terminal_size(0, master_fd)

    def _relay_sig(signum: int, _frame: object) -> None:
        if waiting:
            deferred_signals.append(signum)
        elif signum == signal.SIGTSTP:
            if terminal_active:
                if exit_code is None and not supervised:
                    with contextlib.suppress(ProcessLookupError):
                        os.kill(child_pid, signum)
                signal.signal(signal.SIGTSTP, signal.SIG_DFL)
                os.kill(os.getpid(), signum)
        elif exit_code is None:
            signal_times.append(time.monotonic())
            _signal_child(child_pid, signum)

    # A Python signal handler can run after waitpid reaps but before we record it.
    def _poll_child() -> bool:
        nonlocal waiting, exit_code, deferred_signals
        waiting = True
        try:
            wpid, status = os.waitpid(child_pid, os.WNOHANG)
        except ChildProcessError:
            exit_code = 0
        else:
            if wpid == child_pid:
                exit_code = _decode_status(status)
        waiting = False
        pending, deferred_signals = deferred_signals, []
        for signum in pending:
            _relay_sig(signum, None)
        if exit_code is None and escalation is not None:
            escalation.check()
        return exit_code is not None

    prev_handlers: dict[signal.Signals, signal._HANDLER] = {}
    old_attrs: list[int | list[bytes | int]] | None = None
    try:
        try:
            for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGTSTP, signal.SIGWINCH):
                handler = _on_winsize if sig == signal.SIGWINCH else _relay_sig
                with contextlib.suppress(OSError, ValueError):
                    prev_handlers[sig] = signal.signal(sig, handler)
            with contextlib.suppress(termios.error, OSError):
                old_attrs = termios.tcgetattr(0)
                tty.setraw(0)
            if restore_sigmask is not None:
                signal.pthread_sigmask(signal.SIG_SETMASK, restore_sigmask)
            output_error = _pty_copy_loop(master_fd, _poll_child)
        finally:
            terminal_active = False
            if old_attrs is not None:
                with contextlib.suppress(termios.error, OSError):
                    termios.tcsetattr(0, termios.TCSAFLUSH, old_attrs)
            for sig in (signal.SIGWINCH, signal.SIGTSTP):
                if sig in prev_handlers:
                    with contextlib.suppress(OSError, ValueError):
                        signal.signal(sig, prev_handlers.pop(sig))
            with contextlib.suppress(OSError):
                os.close(master_fd)

        if exit_code is None and not signal_times:
            _relay_sig(signal.SIGHUP, None)
        while exit_code is None:
            if not _poll_child():
                time.sleep(0.05)
    finally:
        for s, h in prev_handlers.items():
            with contextlib.suppress(OSError, ValueError):
                signal.signal(s, h)

    if output_error is not None:
        raise PtyOutputError(output_error.errno, output_error.strerror) from output_error
    return exit_code


def _pty_copy_loop(
    master_fd: int,
    poll_child: typing.Callable[[], bool],
) -> OSError | None:
    """Bidirectional copy between stdin/stdout and a PTY master fd.

    Return any stdout write error. A missing original stdout can leave fd 1
    available for another file.

    Exits after the host tty or master closes, or when the child has exited
    and its PTY has gone quiet. The child check matters because a GUI session
    (``dbus-launch startxfce4``) leaves the window-manager and panel processes
    holding the pty slave open after the login shell has exited: without it the
    relay would wait for an EOF that never comes, and the session could not be
    exited at all.

    The select never blocks indefinitely: an idle pty is polled every
    ``_COPY_POLL_SECS``, both so the child's death is noticed while its
    orphans hold the slave open and so *escalation* (a relayed signal the
    child outlived) gets its turn while the child is still alive.
    """
    fds = [0, master_fd]
    child_dead = False
    while fds:
        try:
            rfds, _, _ = select.select(fds, [], [], _COPY_POLL_SECS)
        except (OSError, ValueError, InterruptedError):
            break
        if child_dead and not rfds:
            # Child is dead and the pty produced nothing this window: the
            # writers left are orphans, not the session. Stop relaying.
            break
        if not child_dead:
            child_dead = poll_child()
            if child_dead and 0 in fds:
                fds.remove(0)
        host_input_closed = False
        if 0 in fds and 0 in rfds:
            try:
                data = os.read(0, 4096)
            except OSError:
                data = b""
            if not data:
                host_input_closed = True
            else:
                try:
                    os.write(master_fd, data)
                except OSError:
                    break
        if master_fd in rfds:
            try:
                data = os.read(master_fd, 4096)
            except OSError:
                data = b""
            if not data:
                break
            try:
                if sys.__stdout__ is None:
                    raise OSError(errno.EBADF, "stdout is unavailable")
                remaining = memoryview(data)
                while remaining:
                    written = os.write(1, remaining)
                    if written == 0:
                        raise OSError(errno.EIO, "stdout write made no progress")
                    remaining = remaining[written:]
            except OSError as exc:
                return exc
        if host_input_closed:
            break
    return None


def _wait_for_child_with_signals(
    pid: int,
    *,
    timeout: int | None = None,
    escalate: typing.Callable[[], None] | None = None,
    supervised: bool = False,
    restore_sigmask: typing.Iterable[int] | None = None,
    fail_on_signal: bool = False,
) -> int:
    """Wait for *pid* while forwarding terminal signals to the child.

    Installs handlers for SIGINT, SIGTERM and SIGHUP that relay each
    signal to the child's process group. When *escalate* is given and the
    child outlives the first relayed signal by ``_ESCALATE_GRACE_SECS``, the
    callback runs once: it is the caller's way of forcing the session down
    where the relayed signal did not (an interactive shell ignores SIGTERM,
    a GUI may sit in a session of its own), so the wait always ends.
    On ``KeyboardInterrupt`` (or any exception that unwinds the wait), the
    child is sent SIGTERM and then SIGKILL after a brief grace period so it
    never gets orphaned.
    """
    signal_times: list[float] = []
    first_signal = 0
    deferred: list[int] = []
    waiting = False
    reaped = False

    def _relay(signum: int, _frame: object) -> None:
        nonlocal first_signal
        if waiting:
            deferred.append(signum)
        elif not reaped:
            first_signal = first_signal or signum
            signal_times.append(time.monotonic())
            _signal_child(pid, signum)

    def _poll() -> tuple[int, int]:
        nonlocal waiting, reaped
        waiting = True
        try:
            waited, status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            reaped = True
            raise
        else:
            reaped = waited == pid
        finally:
            waiting = False
        for signum in deferred:
            _relay(signum, None)
        deferred.clear()
        return waited, status

    prev_handlers: dict[signal.Signals, signal._HANDLER] = {}
    for sig in _RELAY_SIGNALS:
        with contextlib.suppress(OSError, ValueError):
            prev_handlers[sig] = signal.signal(sig, _relay)

    if escalate is None and not supervised:
        escalate = functools.partial(_signal_child, pid, signal.SIGKILL)
    escalation = _StuckSignalEscalation(signal_times, escalate) if escalate is not None else None
    try:
        if restore_sigmask is not None:
            signal.pthread_sigmask(signal.SIG_SETMASK, restore_sigmask)
        returncode = _wait_for_child(pid, timeout=timeout, escalation=escalation, poll=_poll)
    except BaseException:
        if not reaped:
            if supervised:
                # A launcher must stay alive to reap and stop its guest.
                _signal_child(pid, signal.SIGTERM)
                _wait_for_child(pid, poll=_poll)
            else:
                _kill_child(pid)
        raise
    finally:
        for sig, handler in prev_handlers.items():
            with contextlib.suppress(OSError, ValueError):
                signal.signal(sig, handler)

    return returncode or (128 + first_signal if fail_on_signal and first_signal else 0)


def _kill_child(pid: int) -> None:
    """Best-effort SIGTERM → wait → SIGKILL for *pid*."""
    try:
        if os.waitpid(pid, os.WNOHANG)[0]:
            return
    except ChildProcessError:
        return
    _signal_child(pid, signal.SIGTERM)
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        try:
            wpid, _ = os.waitpid(pid, os.WNOHANG)
            if wpid != 0:
                return
        except ChildProcessError:
            return
        time.sleep(0.05)
    _signal_child(pid, signal.SIGKILL)
    with contextlib.suppress(ChildProcessError):
        os.waitpid(pid, 0)


def _wait_for_child(
    pid: int,
    *,
    timeout: int | None = None,
    escalation: _StuckSignalEscalation | None = None,
    poll: typing.Callable[[], tuple[int, int]] | None = None,
) -> int:
    """Wait for *pid* to exit, returning its exit code.

    Polls with WNOHANG instead of one blocking waitpid: Python retries a
    blocking wait straight through a signal handler (PEP 475), which would
    leave the escalation no chance to act between the signal and the
    child's death. If the child was killed by a signal, returns
    ``128 + signum``.
    """
    deadline = None if timeout is None else time.monotonic() + timeout
    while True:
        wpid, status = poll() if poll is not None else os.waitpid(pid, os.WNOHANG)
        if wpid != 0:
            return _decode_status(status)
        if escalation is not None:
            escalation.check()
        now = time.monotonic()
        if deadline is not None and now >= deadline:
            _signal_child(pid, signal.SIGKILL)
            deadline = None
        time.sleep(0.01 if deadline is not None else 0.05)


def _report_guest_launch_failure(exc: BaseException) -> None:
    from chroot_distro.message import escape_controls, format_json_diagnostic, json_output_enabled

    detail = str(exc) if isinstance(exc, OSError) else ascii(exc)
    message = f"chroot-distro: {detail}"
    message = format_json_diagnostic("error", message) if json_output_enabled() else escape_controls(message)
    with contextlib.suppress(OSError):
        os.write(2, (message + "\n").encode("utf-8", errors="backslashreplace"))


def _decode_status(status: int) -> int:
    """Decode a waitpid status into an exit code."""
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return 1


def _read_all(fd: int) -> bytes:
    """Read all data from file descriptor *fd*."""
    chunks: list[bytes] = []
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


def _read_pt_interp(data: bytes, is64: bool, endian: str) -> str | None:
    """Extract the PT_INTERP path from raw ELF *data*, or None."""
    import struct as _struct

    pt_interp = 3
    if is64:
        (e_phoff,) = _struct.unpack_from(endian + "Q", data, 32)
        e_phentsize, e_phnum = _struct.unpack_from(endian + "HH", data, 54)
        for i in range(e_phnum):
            base = e_phoff + i * e_phentsize
            (p_type,) = _struct.unpack_from(endian + "I", data, base)
            if p_type == pt_interp:
                (p_offset,) = _struct.unpack_from(endian + "Q", data, base + 8)
                (p_filesz,) = _struct.unpack_from(endian + "Q", data, base + 32)
                return data[p_offset : p_offset + p_filesz].rstrip(b"\x00").decode("ascii", "replace")
    else:
        (e_phoff,) = _struct.unpack_from(endian + "I", data, 28)
        e_phentsize, e_phnum = _struct.unpack_from(endian + "HH", data, 42)
        for i in range(e_phnum):
            base = e_phoff + i * e_phentsize
            (p_type,) = _struct.unpack_from(endian + "I", data, base)
            if p_type == pt_interp:
                (p_offset,) = _struct.unpack_from(endian + "I", data, base + 4)
                (p_filesz,) = _struct.unpack_from(endian + "I", data, base + 16)
                return data[p_offset : p_offset + p_filesz].rstrip(b"\x00").decode("ascii", "replace")
    return None


def _binary_interpreter(target: str) -> str | None:
    """Return *target*'s PT_INTERP (dynamic linker) path, or None.

    Best-effort: reads the ELF header and program headers. Used to run the
    shell via its interpreter explicitly when a direct execve fails with
    ENOENT despite the binary and interpreter both existing (a Termux/Android
    quirk on the chroot login path).
    """
    try:
        with open(target, "rb") as fh:
            head = fh.read(64)
            if head[:4] != b"\x7fELF":
                return None
            is64 = head[4] == 2
            endian = "<" if head[5] == 1 else ">"
            fh.seek(0)
            return _read_pt_interp(fh.read(), is64, endian)
    except OSError:
        return None


def _termux_execvpe(file: str, args: list[str], env: dict[str, str]) -> typing.NoReturn:
    """Exec with guest PATH lookup, bypassing termux-exec on Android."""
    encoded_args = [os.fsencode(arg) for arg in args]
    encoded_env = [os.fsencode(f"{key}={value}") for key, value in env.items()]
    if not encoded_args or not encoded_args[0]:
        raise ValueError("execve: argv must start with a non-empty string")
    if any(not key or "=" in key for key in env):
        raise ValueError("execve: illegal environment variable name")
    if any(b"\0" in entry for entry in (os.fsencode(file), *encoded_args, *encoded_env)):
        raise ValueError("execve: embedded null byte")

    argv = (ctypes.c_char_p * (len(encoded_args) + 1))(*encoded_args)
    envp = (ctypes.c_char_p * (len(encoded_env) + 1))(*encoded_env)
    execve = get_libc().execve
    paths = [file] if os.path.dirname(file) else [os.path.join(path, file) for path in os.get_exec_path(env)]
    first_error = None
    last_error = None
    for path in paths:
        execve(os.fsencode(path), argv, envp)
        err = ctypes.get_errno()
        last_error = OSError(err, os.strerror(err), path)
        if first_error is None and err not in (errno.ENOENT, errno.ENOTDIR):
            first_error = last_error
    assert last_error is not None
    raise first_error or last_error


def _try_exec(cmd: list[str], run_env: dict[str, str]) -> None:
    """Exec *cmd*, retrying an existing ELF binary through its interpreter."""
    exec_guest = _termux_execvpe if IS_TERMUX else os.execvpe
    try:
        exec_guest(cmd[0], cmd, run_env)
    except OSError as exc:
        if exc.errno not in (errno.ENOENT, errno.EACCES) or not os.path.exists(cmd[0]):
            raise
        interp = _binary_interpreter(cmd[0])
        if not interp or not os.path.exists(interp):
            raise
        exec_guest(interp, [interp, *cmd], run_env)
