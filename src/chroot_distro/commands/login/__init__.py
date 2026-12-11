# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""`chroot-distro login`: resolve a session, mount for it, and enter it.

`commands/run.py` re-enters this file through `args._run_inner`, so this is the
body of `run` as well, and `run_inner is not None` is the test throughout for "not
an interactive login". Only a shared `ContainerLock` is taken, since concurrent
sessions of one container are allowed. The guarded installed-state check rejects
incomplete installs under that lock before guest detection or setup.

Order matters. Who and where is settled first (user, home, workdir, env, with
precedence CLI flag > `CD_*` env > the image manifest), because the mount set
depends on those answers; only then is the namespace and mount state built.
`bindings.get_bindings` names the mounts and `helpers/isolation.py` applies them,
so nothing here decides what a mount is.

The lifecycle lock protects mount setup, session publication and teardown.
The guest waits after chroot until the host publishes its reservation and mounts.
A later session may adopt the protected options of that same mount generation.
The last foreground exit sweeps remaining guests and unmounts. A detached
command leaves its mounts available after it exits, until stop or the next
launch with no guests left. Failed teardown leaves a record for retry.

A join adds missing mounts to the live session's existing set. The recorded
sharing flags, binds and environment are adopted before resolving guest
settings. The join must use the same isolation mode.

Account alignment pins the installed rootfs and serializes passwd edits and
identity refreshes under the session lock. Numeric selectors keep their IDs.
Display forwarding uses the resulting guest identity.

A Termux rootfs is a separate shape rather than a variant: the session runs
`$PREFIX/bin/login` and takes its uid from the owner of the in-rootfs Termux home,
because Termux executables are commonly mode 700 and a mismatched uid cannot run
them. Detection requires a launcher from the guest rootfs. On Android, cache
setup creates directories only on the guest rootfs mount.

An Android kernel refusal can lead to one retry with an unchrooted holder.
A missing mount namespace uses a chroot with a warning. Maximum isolation
keeps its sharing restrictions in both cases. The authenticated holder
determines namespace entry and capability drops.

A parked holder keeps namespaces alive across sessions. Foreground commands
use `chroot_and_run` or `enter_and_run_with_pty`, and each waits for its own
descendants before teardown. `spawn_detached` starts detached runs. The
no-new-privileges flag also applies when a command joins a holder.

Detached output uses a validated append descriptor under pinned runtime storage.
Startup failures close resources before the shared teardown; after a successful
start, diagnostics leave the child's reservation in place.

Foreground PTY output failures reach dispatch after session teardown and lock release.
"""

import contextlib
import errno
import logging
import os
import shlex
import signal
import stat
import sys
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from functools import partial

import chroot_distro.helpers.mount_manager as mount_manager
import chroot_distro.helpers.namespace as namespace
import chroot_distro.helpers.session as session
from chroot_distro import arch, dirfd
from chroot_distro.commands.login import bindings
from chroot_distro.commands.login.chroot_cmd import (
    ChrootConfig,
    build_chroot_config,
)
from chroot_distro.commands.login.env import (
    ANDROID_HOST_ENV_VARS,
    IMAGE_ENV_BLOCKED,
    apply_user_env,
    inherited_env_entries,
    inject_env_profile,
    manifest_arch,
    manifest_has_command,
    manifest_shell,
    persistable_env,
    read_cd_env,
    read_manifest_arch,
    read_runtime_manifest,
    resolve_override,
    resolve_term,
    runtime_env,
    runtime_keys,
    runtime_string,
    runtime_string_list,
    user_env_keys,
)
from chroot_distro.commands.login.passwd import (
    account_id,
    read_account_records,
    resolve_host_home,
    resolve_rootfs_path,
    set_passwd_uid_gid,
    sync_passwd_to_home_owner,
)
from chroot_distro.constants import (
    DEFAULT_PATH_ENV,
    IS_TERMUX,
    PROGRAM_NAME,
    TERMUX_APP_PACKAGE,
    TERMUX_HOME,
    TERMUX_PREFIX,
)
from chroot_distro.exceptions import ChrootDistroError, MountError, MountRollbackError
from chroot_distro.helpers import isolation, session_stop
from chroot_distro.helpers.android import termux_home_owner_ids
from chroot_distro.helpers.display import DisplaySetup, _source_info, resolve_display_env, visible_display_endpoints
from chroot_distro.helpers.isolation import resolve_isolated, safe_hostname
from chroot_distro.helpers.namespace import NamespaceError, NamespaceHolder
from chroot_distro.helpers.nvidia import (
    WSL_LIB_ROOT,
    detect_nvidia_gpu,
    is_wsl,
    nvidia_env_vars,
    setup_ldconfig_for_wsl,
)
from chroot_distro.helpers.rootfs import ensure_hosts_entry, write_resolv_conf
from chroot_distro.helpers.session_registry import SessionHandle, register_session, storage_identity
from chroot_distro.helpers.shifted_rootfs import recover_rootfs, switch_rootfs
from chroot_distro.helpers.tar_extract import safe_resolve_parts_at
from chroot_distro.helpers.x11 import (
    provision_guest_xauthority,
    read_display_cookie,
    remote_xauthority_source,
    resolve_host_x11_env,
    resolve_invoking_uid,
)
from chroot_distro.helpers.xauthority import XauthEntry, local_display_number
from chroot_distro.locking import ContainerLock
from chroot_distro.message import StdoutError, crit_error, log_info, quote_path, warn
from chroot_distro.names import require_valid_name
from chroot_distro.ownership import OwnerMap, read_owner_map
from chroot_distro.paths import (
    container_dir,
    container_is_installed,
    container_log_path,
    container_rootfs,
    open_container_dir,
    open_container_log,
    open_container_rootfs,
)
from chroot_distro.syscalls._constants import CLONE_NEWUSER
from chroot_distro.syscalls.capabilities import mkdir_as
from chroot_distro.syscalls.chroot import (
    DetachedLaunchError,
    PtyOutputError,
    chroot_and_run,
    enter_chroot,
    spawn_detached,
)
from chroot_distro.syscalls.mount import fd_path
from chroot_distro.syscalls.nsenter import enter_and_run_with_pty

log = logging.getLogger(__name__)


# Shared with the isolated build path; private alias for local callers.
_safe_hostname = safe_hostname


@dataclass
class _PreparedLogin:
    config: ChrootConfig
    env: dict[str, str]
    holder: NamespaceHolder | None
    has_userns: bool
    mounts: session.MountState
    previous_mounts: session.MountState | None
    added: list[str]
    user: str
    isolated: bool
    minimal: bool
    shifted: bool = False


class ShiftedStartupError(ChrootDistroError):
    """An isolated startup failed before running anything in a shifted tree."""


def _exit_teardown(container_name: str, rootfs: str, handle: SessionHandle) -> None:
    with session.lock(container_name) as state_fd:
        handle.close()
        mounts = session.load_mount_state(container_name, state_fd)
        if mounts is None or mounts.generation != handle.generation or mounts.pending:
            return
        if session.live_sessions(container_name, state_fd, mounts):
            return
        if mounts.retain_detached:
            return
        holder = namespace.get_live_holder(container_name, state_fd=state_fd, target_rootfs=rootfs)
        session_stop.mark_pending(container_name, state_fd, mounts)
        survivors = session.reap_chroot_processes(
            container_name, holder, signal.SIGTERM, 1.0, 2.0, state_fd=state_fd,
        )
        if survivors:
            warn(
                f"Processes {survivors} in container '{container_name}' survived SIGKILL. "
                f"Run '{PROGRAM_NAME} kill {container_name}' to retry cleanup."
            )
            return
        session_stop.finish_mount_cleanup(container_name, rootfs, state_fd, holder)


def command_login(args) -> None:
    """Spawn an interactive shell (or custom command) inside the container."""
    container_name = args.container_name
    require_valid_name(container_name)

    from_run = getattr(args, "_run_manifest", None) is not None

    def start() -> None:
        with ContainerLock(container_name, exclusive=False, command="login"):
            _command_login_inner(container_name, args)

    try:
        if not from_run:
            prepare_container_ownership(container_name, args)
        try:
            start()
        except ShiftedStartupError as exc:
            if from_run:
                raise
            warn(f"Could not start with shifted IDs: {exc}. Retrying with ordinary file ownership.")
            args._disable_shifted_storage = True
            prepare_container_ownership(container_name, args)
            start()
    except PtyOutputError as exc:
        stream = sys.__stdout__
        if exc.errno == errno.EPIPE or (exc.errno == errno.EBADF and stream is None):
            raise StdoutError(stream) from exc
        raise ChrootDistroError(f"could not forward guest output to stdout: {exc}") from exc


def prepare_container_ownership(container_name: str, args) -> None:
    """Change the selected rootfs generation before taking the session's shared lock."""
    isolated = resolve_isolated(args)
    if getattr(args, "get_chroot_cmd", False) or (isolated and getattr(args, "minimal", False)):
        return
    try:
        root_fd = open_container_rootfs(container_name)
    except FileNotFoundError:
        return
    try:
        current = read_owner_map(root_fd)
    finally:
        os.close(root_fd)
    if not isolated and current is None:
        return
    lock = ContainerLock(container_name, exclusive=True, command="prepare ownership")
    if not lock.acquire():
        return
    try:
        with session.lock(container_name) as state_fd, contextlib.ExitStack() as pins:
            if not container_is_installed(container_name):
                return
            mounts = session.load_mount_state(container_name, state_fd)
            if (mounts is not None and mounts.pending) or session.has_active_session(container_name):
                return
            directory = open_container_dir(container_name)
            pins.callback(os.close, directory)
            rootfs = container_rootfs(container_name, dir_fd=directory)
            holder = namespace.get_live_holder(container_name, state_fd=state_fd, target_rootfs=rootfs)
            if session.get_active_chroot_pids(container_name, holder=holder):
                return
            if mounts is not None or holder is not None:
                session_stop.mark_pending(container_name, state_fd, mounts)
                session_stop.finish_mount_cleanup(container_name, rootfs, state_fd, holder)
            recover_rootfs(directory)
            root_fd = open_container_rootfs(container_name)
            pins.callback(os.close, root_fd)
            current = read_owner_map(root_fd)
            remap = isolated and not getattr(args, "_disable_shifted_storage", False)
            selected = isolation.choose_ownership(rootfs, current) if remap else None
            if selected == current:
                return
            if selected is not None:
                try:
                    switch_rootfs(directory, selected, validate=lambda path: isolation.validate_shifted_rootfs(path, selected))
                except (OSError, MountError, NamespaceError) as exc:
                    warn(f"Could not shift rootfs ownership: {exc}. Continuing with the remaining isolation.")
                else:
                    return
            if current is not None:
                try:
                    switch_rootfs(directory, None)
                except (OSError, MountError) as exc:
                    raise ChrootDistroError(f"Cannot recover ordinary file ownership for '{container_name}': {exc}") from exc
    finally:
        lock.release()


def _detect_dist_type(rootfs: str) -> str:
    """Distinguish the guest launcher from one exposed by a host /data bind."""
    launcher = (*TERMUX_PREFIX.strip("/").split("/"), "bin", "login")
    with contextlib.ExitStack() as stack:
        try:
            root_fd = dirfd.opendir(rootfs)
            stack.callback(os.close, root_fd)
            parts = safe_resolve_parts_at(root_fd, launcher)
            if not parts:
                return "normal"
            parent_fd = dirfd.descend_at(root_fd, parts[:-1])
            stack.callback(os.close, parent_fd)
            if not stat.S_ISREG(dirfd.lstat_at(parent_fd, parts[-1]).st_mode):
                return "normal"
            root = os.readlink(fd_path(root_fd))
        except OSError:
            return "normal"

        paths = (os.path.join(root, *launcher), os.path.join(root, *parts))
        for mount in mount_manager.get_active_mounts(root):
            if any(os.path.commonpath((mount, path)) == mount for path in paths):
                return "normal"
    return "termux"


def _resolve_login_user(container_name: str, user_arg: str) -> dict:
    user_spec, separator, group_spec = user_arg.partition(":")
    if not user_spec or (separator and not group_spec) or "\0" in user_arg:
        raise ChrootDistroError("--user requires a user and, after ':', a group.")

    root_fd = open_container_rootfs(container_name)
    try:
        passwd = read_account_records(root_fd, "passwd")
        group_db = read_account_records(root_fd, "group")
    except OSError as exc:
        raise ChrootDistroError(f"cannot read guest accounts: {quote_path(str(exc))}") from exc
    finally:
        os.close(root_fd)

    numeric = user_spec.isascii() and user_spec.isdecimal()
    home, shell = "/", "/bin/sh"
    account_name = user_spec
    try:
        if numeric:
            uid = account_id(user_spec)
            entry = next(
                (
                    row for row in passwd
                    if len(row) > 2
                    and row[2].isascii()
                    and row[2].isdecimal()
                    and (row[2].lstrip("0") or "0") == str(uid)
                ),
                None,
            )
        else:
            entry = next((row for row in passwd if row[0] == user_spec), None)
            if entry is None and (passwd or user_spec != "root"):
                raise ChrootDistroError(f"no user {quote_path(user_spec)} defined in guest /etc/passwd.")
            uid = 0

        gid = uid
        if entry is not None:
            if len(entry) != 7 or any("\0" in field for field in entry):
                raise ValueError("malformed guest passwd entry")
            account_name, _, uid_text, gid_text, _, guest_home, guest_shell = entry
            uid, gid = account_id(uid_text), account_id(gid_text)
            home, shell = guest_home or "/", guest_shell or "/bin/sh"

        groups = []
        if separator:
            if group_spec.isascii() and group_spec.isdecimal():
                gid = account_id(group_spec)
            else:
                group = next((row for row in group_db if row[0] == group_spec), None)
                if group is None:
                    raise ChrootDistroError(f"no group {quote_path(group_spec)} defined in guest /etc/group.")
                if len(group) != 4:
                    raise ValueError("malformed guest group entry")
                gid = account_id(group[2])
        else:
            groups = [gid]
            if entry is not None:
                for group in group_db:
                    if len(group) == 4 and account_name in group[3].split(","):
                        member_gid = account_id(group[2])
                        if member_gid not in groups:
                            groups.append(member_gid)
    except ValueError as exc:
        raise ChrootDistroError(f"invalid guest identity {quote_path(user_arg)}: {exc}.") from exc

    return {
        "name": user_spec,
        "uid": str(uid),
        "gid": str(gid),
        "groups": [str(member_gid) for member_gid in groups],
        "home": home,
        "shell": shell,
    }


# Old Android kernels omit fdinfo mount IDs. Check the pinned tree for mounts
# before and after reading the guest home owner on those kernels.
def _termux_guest_identity(container_name: str) -> tuple[str, str, list[str]]:
    try:
        with contextlib.ExitStack() as stack:
            legacy_mount_check = False
            try:
                root_fd = open_container_rootfs(container_name, same_mount=True)
            except OSError as exc:
                if not IS_TERMUX or exc.errno != errno.ENOTSUP:
                    raise
                root_fd = open_container_rootfs(container_name)
                legacy_mount_check = True
            stack.callback(os.close, root_fd)
            legacy_root = os.readlink(fd_path(root_fd)) if legacy_mount_check else None
            if legacy_root is not None:
                mount_manager.refuse_rootfs_mounts(root_fd)
            parts = safe_resolve_parts_at(root_fd, TERMUX_HOME.split("/"))
            if not parts:
                raise OSError("invalid Termux home path")
            home_fd = dirfd.descend_at(root_fd, parts, same_mount=legacy_root is None)
            stack.callback(os.close, home_fd)
            info = os.fstat(home_fd)
            if legacy_root is not None:
                mount_manager.refuse_rootfs_mounts(root_fd)
                if (
                    info.st_dev != os.fstat(root_fd).st_dev
                    or os.readlink(fd_path(root_fd)) != legacy_root
                    or os.readlink(fd_path(home_fd)) != os.path.join(legacy_root, *parts)
                ):
                    raise OSError(errno.EXDEV, "Termux home is outside the pinned rootfs")
            uid, gid = info.st_uid, info.st_gid
    except (OSError, MountError) as exc:
        try:
            uid, gid = termux_home_owner_ids() if IS_TERMUX else (0, 0)
        except OSError:
            uid, gid = 0, 0
        if uid == 0:
            raise ChrootDistroError(f"cannot determine the guest Termux home owner: {quote_path(str(exc))}") from exc

    group_ids = []
    if IS_TERMUX and uid != 0 and uid == resolve_invoking_uid():
        try:
            import pwd

            account = pwd.getpwuid(uid)
            group_ids = os.getgrouplist(account.pw_name, account.pw_gid)
        except (AttributeError, KeyError, OSError):
            group_ids = [gid, 3003, 9997]

    return str(uid), str(gid), [str(group_id) for group_id in group_ids]


def _align_login_account(
    container_name: str,
    user_spec: str,
    user: dict,
    *,
    owner_ids: tuple[int, int] | None = None,
    shared_home: bool = False,
    state_fd: int | None = None,
) -> dict:
    username = user["name"]
    if (username.isascii() and username.isdecimal()) or (owner_ids is None and user["home"] in ("", "/")):
        return user
    if username == "root":
        owner_ids = (0, 0)
    if owner_ids is not None and username != "root" and owner_ids[0] == 0:
        if shared_home:
            raise ChrootDistroError(f"refusing to map guest account {quote_path(username)} to UID 0 for --shared-home")
        return user

    try:
        with session.lock(container_name) if state_fd is None else contextlib.nullcontext():
            root_fd = open_container_rootfs(container_name, same_mount=True)
            try:
                if owner_ids is None:
                    result = sync_passwd_to_home_owner(root_fd, username, user["home"], int(user["uid"]))
                else:
                    result = set_passwd_uid_gid(
                        root_fd, username, *owner_ids, release_conflicts=not IS_TERMUX and username != "root"
                    )
                if result is not None:
                    return _resolve_login_user(container_name, user_spec)
                if shared_home:
                    raise ChrootDistroError(f"guest account {quote_path(username)} has no usable /etc/passwd entry")
            finally:
                os.close(root_fd)
    except (OSError, UnicodeError) as exc:
        if owner_ids is not None and (
            user["uid"] != str(owner_ids[0]) or (":" not in user_spec and user["gid"] != str(owner_ids[1]))
        ):
            warn(f"cannot align guest account {quote_path(username)}: {quote_path(str(exc))}")
        else:
            log.debug("Could not align guest account: %s", exc)
    return user


def _merge_image_path(image_path: str, system_path: str) -> str:
    """Merge image PATH with system PATH; image dirs come first."""
    image_dirs = [d for d in image_path.split(":") if d]
    system_dirs = [d for d in system_path.split(":") if d]
    seen: set[str] = set()
    merged: list[str] = []
    for d in image_dirs + system_dirs:
        if d not in seen:
            merged.append(d)
            seen.add(d)
    return ":".join(merged)


def _ensure_guest_arch_runnable(container_path: str, rootfs: str, *, claimed_arch: str | None = None) -> str:
    """Register a QEMU handler for a foreign-arch guest, or refuse to enter it.

    A known guest ELF takes precedence. With only a manifest claim, failure
    to register warns because the files may still run on this host.

    Runs before the mounts, but the `F` flag in the registration is what makes
    that irrelevant: the kernel holds the emulator open, so it never has to be
    reachable from inside the rootfs.
    """
    from chroot_distro.helpers.binfmt import ensure_handler
    from chroot_distro.message import quote_path

    host_arch = arch.get_device_cpu_arch()
    on_disk = arch.detect_installed_arch(rootfs)
    confirmed = on_disk not in ("", "unknown")
    guest_arch = on_disk if confirmed else (
        read_manifest_arch(container_path) if claimed_arch is None else claimed_arch
    )
    if not guest_arch or not arch.needs_emulation(guest_arch, host_arch):
        return guest_arch or host_arch

    interpreter, reason = ensure_handler(guest_arch)
    if interpreter:
        log.debug("%s runs '%s' binaries for this session", interpreter, guest_arch)
        return guest_arch or host_arch

    detail = (
        f"Container architecture '{quote_path(guest_arch)}' does not match host "
        f"architecture '{host_arch}', and no emulator was registered ({reason}). "
        f"Install a QEMU user-mode emulator for '{quote_path(guest_arch)}'."
    )
    if confirmed:
        crit_error(f"{detail} Its binaries cannot execute.")
        sys.exit(1)
    warn(f"{detail} Binaries may fail to execute.")
    return guest_arch


def _build_termux_env(rootfs, image_env, extra_env, minimal, isolated, container_name=""):
    env: dict = {}
    if not minimal:
        env["HOME"] = TERMUX_HOME
        env["PATH"] = f"{TERMUX_PREFIX}/bin"
        env["PREFIX"] = TERMUX_PREFIX
        env["TMPDIR"] = f"{TERMUX_PREFIX}/tmp"
        env["LANG"] = "en_US.UTF-8"
        env["ANDROID_DATA"] = "/data"
        env["ANDROID_ROOT"] = "/system"
        env["HOSTNAME"] = _safe_hostname(container_name)

    # Image manifest Env applies in every mode (including isolated and minimal).
    for entry in image_env:
        key, _, val = entry.partition("=")
        if key and key not in IMAGE_ENV_BLOCKED:
            if key == "PATH":
                env["PATH"] = _merge_image_path(val, env.get("PATH", ""))
            else:
                env[key] = val

    if IS_TERMUX and not isolated and not minimal:
        for var in ANDROID_HOST_ENV_VARS:
            val = os.environ.get(var, "")
            if val:
                env[var] = val

    host_term = env.get("TERM") or os.environ.get("TERM", "")
    env["TERM"] = resolve_term(rootfs, host_term)
    host_colorterm = os.environ.get("COLORTERM", "")
    if host_colorterm:
        env["COLORTERM"] = host_colorterm
    apply_user_env(env, extra_env)
    # Drop host Termux linker vars: they point at host paths that don't exist
    # inside the chroot, making the guest linker print "This is <prog>, the
    # helper program for dynamic executables" instead of running the binary.
    # The guest's own $PREFIX/etc/profile rebuilds what it needs.
    env.pop("LD_LIBRARY_PATH", None)
    env.pop("LD_PRELOAD", None)
    return env


def _build_normal_env(rootfs, image_env, login_user, login_home, extra_env, minimal, isolated, container_name=""):
    env: dict = {}

    if not minimal:
        env["PATH"] = DEFAULT_PATH_ENV
        env["HOSTNAME"] = _safe_hostname(container_name)
        if IS_TERMUX:
            env["MOZ_FAKE_NO_SANDBOX"] = "1"
            env["PULSE_SERVER"] = "127.0.0.1"

    # Image manifest Env applies in every mode (including isolated and minimal).
    for entry in image_env:
        key, _, val = entry.partition("=")
        if key and key not in IMAGE_ENV_BLOCKED:
            if key == "PATH":
                env["PATH"] = _merge_image_path(val, env.get("PATH", ""))
            else:
                env[key] = val

    if IS_TERMUX and not isolated and not minimal:
        for var in ANDROID_HOST_ENV_VARS:
            val = os.environ.get(var, "")
            if val:
                env[var] = val

    if not minimal:
        env["HOME"] = login_home
        env["USER"] = login_user
    host_term = env.get("TERM") or os.environ.get("TERM", "")
    env["TERM"] = resolve_term(rootfs, host_term)
    host_colorterm = os.environ.get("COLORTERM", "")
    if host_colorterm:
        env["COLORTERM"] = host_colorterm
    apply_user_env(env, extra_env)
    return env


def _usable_login_shell(rootfs: str, shell: str) -> bool:
    if not shell or "\0" in shell:
        return False
    try:
        mode = os.stat(resolve_rootfs_path(rootfs, shell)).st_mode
    except (OSError, UnicodeError):
        return False
    return stat.S_ISREG(mode) and bool(mode & 0o111)


def find_login_shell(rootfs, config, login_shell):
    """Find an executable passwd shell or the image's Shell[0] fallback."""
    if _usable_login_shell(rootfs, login_shell):
        return login_shell
    fallback = manifest_shell(config)
    return fallback if fallback and _usable_login_shell(rootfs, fallback) else None


def _check_shell_available(rootfs, image_config, image_shell, login_shell, container_name):
    if _usable_login_shell(rootfs, login_shell):
        return login_shell
    if image_shell and _usable_login_shell(rootfs, image_shell):
        return image_shell
    shell, container = quote_path(login_shell), quote_path(container_name)
    if manifest_has_command(image_config):
        crit_error(
            f"shell '{shell}' is not available in container '{container}'. The image defines an "
            f"Entrypoint or Cmd. Use '{PROGRAM_NAME} run {container}' instead."
        )
    else:
        crit_error(f"shell '{shell}' is not available in container '{container}' and the image has no Entrypoint or Cmd.")
    sys.exit(1)


class _MaxIsolationFallback(Exception):  # noqa: N818
    """Max isolation failed mid-setup (Android SELinux); retry the login in
    the old isolated mode."""


def _can_fall_back_to_old_isolated(max_isolation: bool, args) -> bool:
    """True if a failed max-isolation setup may degrade to old isolated.

    Only on Android/Termux, and only once (the retry sets
    ``args._disable_max_isolation``).
    """
    if not (max_isolation and IS_TERMUX):
        return False
    return not getattr(args, "_disable_max_isolation", False)


def _command_login_inner(container_name: str, args) -> None:
    """Run the login, degrading max isolation to the old isolated mode once if
    it cannot be set up on this (Android) kernel."""
    try:
        _command_login_inner_once(container_name, args)
    except _MaxIsolationFallback as exc:
        warn(
            "Maximum isolation could not be set up on this Android kernel "
            f"({exc}). Retrying with an unchrooted namespace holder. "
            "The guest still skips the extra host binds. The kernel may require "
            "host devpts or sysfs mounts."
        )
        args._disable_max_isolation = True
        _command_login_inner_once(container_name, args)


def _translate_host_path_to_guest(host_path: str, rootfs: str, resolved_binds: list[tuple[str, str]]) -> str:
    """Translate a host path to its corresponding guest path based on the resolved bind mounts."""
    host_path = os.path.normpath(host_path)

    best_match_src = None
    best_match_dst = None

    for src, dst in resolved_binds:
        src_norm = os.path.normpath(src)
        match = host_path == src_norm or host_path.startswith(src_norm + os.sep)

        if match and (best_match_src is None or len(src_norm) > len(best_match_src)):
            best_match_src = src_norm
            best_match_dst = dst

    if best_match_src is not None and best_match_dst is not None:
        rel_to_rootfs = os.path.relpath(best_match_dst, rootfs)
        guest_base = "/" if rel_to_rootfs == "." else "/" + rel_to_rootfs.lstrip("/")

        rel_from_src = os.path.relpath(host_path, best_match_src)
        if rel_from_src == ".":
            return guest_base
        return os.path.normpath(os.path.join(guest_base, rel_from_src))

    return host_path


def _create_missing_guest_directory(
    root_fd: int, guest_path: str, uid: int, gid: int, *, home: bool
) -> None:
    if not guest_path.startswith("/") or "\0" in guest_path:
        raise ValueError("expected an absolute guest path")
    path = [part for part in guest_path.split("/") if part not in ("", ".")]
    if not path:
        return
    if home:
        parts = safe_resolve_parts_at(root_fd, path)
    else:
        if ".." in path:
            return
        parent = safe_resolve_parts_at(root_fd, path[:-1])
        parts = [*parent, path[-1]] if parent is not None else None
    if parts is None:
        raise OSError(errno.ELOOP, "cannot resolve the guest path")
    if not parts:
        return

    shift = read_owner_map(root_fd)
    if shift is not None:
        uid, gid = shift.to_host(uid, gid)
    parent_fd = dirfd.descend_at(
        root_fd, parts[:-1], create=home, mkdir_mode=0o755, same_mount=True,
        mkdir_owner=(shift.uid, shift.gid) if shift is not None else None,
    )
    try:
        if dirfd.exists_at(parent_fd, parts[-1]):
            return
        with contextlib.suppress(FileExistsError):
            mkdir_as(parent_fd, parts[-1], 0o700 if home else 0o755, uid, gid)
    finally:
        os.close(parent_fd)


def _prepare_guest_directories(container_name: str, paths: list[str], uid: int, gid: int, *, home: bool = False) -> None:
    if not paths:
        return
    with _open_setup_rootfs(container_name) as root_fd:
        if root_fd is None:
            return
        for guest_path in paths:
            try:
                _create_missing_guest_directory(root_fd, guest_path, uid, gid, home=home)
            except (OSError, ValueError) as exc:
                warn(f"cannot create guest directory {quote_path(guest_path)}: {quote_path(str(exc))}")


def _prepare_termux_cache(container_name: str) -> None:
    package = TERMUX_APP_PACKAGE
    if package in ("", ".", "..") or "/" in package or "\0" in package:
        log.debug("Skipping guest Termux cache for invalid package name %r", package)
        return
    try:
        with contextlib.ExitStack() as stack:
            root_fd = open_container_rootfs(container_name, same_mount=True)
            stack.callback(os.close, root_fd)
            parts = safe_resolve_parts_at(root_fd, ("data", "data", package, "cache"))
            if parts:
                cache_fd = dirfd.descend_at(root_fd, parts, create=True, same_mount=True)
                stack.callback(os.close, cache_fd)
    except (OSError, UnicodeError) as exc:
        log.debug("Could not prepare guest Termux cache: %r", exc)


@contextlib.contextmanager
def _open_setup_rootfs(container_name: str) -> Iterator[int | None]:
    """Pin the installed rootfs for a best-effort configuration edit."""
    try:
        root_fd = open_container_rootfs(container_name, same_mount=True)
    except OSError as exc:
        log.debug("Skipping guest configuration edit: %r", exc)
        yield None
        return
    try:
        yield root_fd
    finally:
        os.close(root_fd)


def _rollback_start(
    name: str,
    rootfs: str,
    state_fd: int,
    holder: NamespaceHolder | None,
    previous: session.MountState | None,
    added: list[str],
) -> None:
    if previous is None:
        session_stop.mark_pending(name, state_fd, session.load_mount_state(name, state_fd))
        survivors = session.reap_chroot_processes(name, holder, signal.SIGTERM, 1.0, 2.0, state_fd=state_fd)
        if survivors:
            raise ChrootDistroError(f"Startup failed and processes {survivors} still need cleanup in '{name}'.")
        session_stop.finish_mount_cleanup(name, rootfs, state_fd, holder)
        return
    try:
        for target in reversed(added):
            mount_manager.safe_unmount(target, holder=holder, rootfs=rootfs)
        remaining = mount_manager.get_active_mounts(rootfs, holder=holder) if added else []
        if {os.path.realpath(path) for path in added}.intersection(os.path.realpath(path) for path in remaining):
            raise MountError(f"Some startup mounts in container '{name}' could not be rolled back.")
        session.save_mount_state(name, state_fd, previous)
    except BaseException:
        session_stop.mark_pending(name, state_fd, previous)
        raise


def _prepare_login(
    container_name: str, args, state_fd: int, manifest, image_config, image_env, *, shift: OwnerMap | None = None,
) -> _PreparedLogin:
    isolated = resolve_isolated(args)
    minimal = getattr(args, "minimal", False)
    if minimal and isolated:
        raise ChrootDistroError("--minimal cannot be combined with --isolated or CD_USE_ISOLATION.")
    skip_extra_mounts = isolated
    use_ns_requested = namespace.should_use_namespaces(isolated)
    max_isolation = isolated and not getattr(args, "_disable_max_isolation", False)
    if shift is not None and not max_isolation:
        raise ChrootDistroError("Stop the current session before opening the shifted rootfs without isolation.")

    rootfs = container_rootfs(container_name)
    mount_state = session.load_mount_state(container_name, state_fd)
    if mount_state is not None and mount_state.pending:
        raise ChrootDistroError(f"Container '{container_name}' needs cleanup. Run '{PROGRAM_NAME} unmount {container_name}'.")
    live = session.live_sessions(container_name, state_fd, mount_state)
    holder = namespace.get_live_holder(container_name, state_fd=state_fd, target_rootfs=rootfs)
    holder_generation = holder.record.generation if holder is not None and holder.record is not None else None
    if live:
        if mount_state is None or mount_state.holder != holder_generation:
            raise NamespaceError(f"The namespace holder changed for '{container_name}'. Unmount it before joining.")
    else:
        if session.get_active_chroot_pids(container_name, holder=holder):
            raise ChrootDistroError(
                f"Container '{container_name}' has untracked guest processes. "
                f"Run '{PROGRAM_NAME} unmount {container_name}' before joining."
            )
        if mount_state is not None or holder is not None or mount_manager.get_active_mounts(rootfs, include_root=True):
            session_stop.mark_pending(container_name, state_fd, mount_state)
            session_stop.finish_mount_cleanup(container_name, rootfs, state_fd, holder)
        mount_state, holder = None, None
    generation = mount_state.generation if mount_state is not None else uuid.uuid4().hex
    live_opts = mount_state.options if mount_state is not None else None

    dist_type = _detect_dist_type(rootfs)
    container_path = container_dir(container_name)
    run_inner = getattr(args, "_run_inner", None)
    image_volumes = runtime_keys(image_config, "Volumes")
    image_ports = runtime_keys(image_config, "ExposedPorts")

    # Precedence: CLI flag > CD_* env > image default. Already resolved by
    # command_run on the `run` path, so these are no-ops there.
    if getattr(args, "user", None) is None:
        args.user = resolve_override(None, "CD_USER")
    if not getattr(args, "work_dir", None):
        args.work_dir = resolve_override(None, "CD_WORKDIR")

    selected_user = getattr(args, "user", None) or runtime_string(image_config, "User")
    login_user = selected_user or ("0" if run_inner is not None and dist_type == "normal" else "root")
    login_wd = getattr(args, "work_dir", "") or ""
    default_workdir = not login_wd
    image_workdir = runtime_string(image_config, "WorkingDir") if default_workdir else None
    image_shell = next(iter(runtime_string_list(image_config, "Shell")), None) if run_inner is None else None
    guest_arch = _ensure_guest_arch_runnable(container_path, rootfs, claimed_arch=manifest_arch(manifest))
    use_shared_home = getattr(args, "shared_home", False)
    shared_tmp = getattr(args, "shared_tmp", False)
    shared_display = getattr(args, "shared_display", False)

    if isolated:
        disabled = []
        if use_shared_home:
            disabled.append("--shared-home")
        if shared_tmp:
            disabled.append("--shared-tmp")
        if shared_display:
            disabled.append("--shared-display")
        if getattr(args, "bind", None):
            disabled.append("--bind")
        if disabled:
            warn(
                "--isolated provides maximum isolation and does not bind any "
                "host paths into the container; the following "
                f"flag(s) are ignored: {', '.join(disabled)}. "
                "Drop --isolated (or use CD_USE_NS=1 for namespace isolation "
                "that keeps the default mounts) if you need them."
            )
        use_shared_home = False
        shared_tmp = False
        shared_display = False
        args.bind = []
    hostname_arg = container_name

    raw_custom_binds = getattr(args, "bind", []) or []
    # CD_ENV entries are layered first so a matching --env override wins.
    extra_env = read_cd_env() + (getattr(args, "env", []) or [])

    # A session joining a live container runs with what that container is
    # already configured for, and what this session adds on top is mounted into
    # it further down. Adoption happens here, before anything is derived from
    # the flags: --shared-display picks the display env and the X11 cookie and
    # --shared-home aligns the guest passwd, so a late adoption would leave the
    # session's own view out of step with the container's real mounts.
    live_custom_binds = {}
    if live_opts is not None and not isolated and not minimal:
        shared_display = shared_display or bool(live_opts.get("shared_display"))
        shared_tmp = shared_tmp or bool(live_opts.get("shared_tmp"))
        use_shared_home = use_shared_home or bool(live_opts.get("shared_home"))
        stored_binds = live_opts.get("custom_binds")
        if isinstance(stored_binds, list):
            live_custom_binds = bindings.select_custom_binds(rootfs, [s for s in stored_binds if isinstance(s, str)])
        extra_env = inherited_env_entries(live_opts.get("custom_env")) + extra_env

    custom_binds = bindings.select_custom_binds(rootfs, raw_custom_binds, live_custom_binds)
    # Keys the caller set explicitly: nothing derived below may overwrite them.
    user_keys = user_env_keys(extra_env)
    login_cmd = getattr(args, "login_cmd", []) or []

    # GPU device nodes (host Linux only; --isolated would defeat them by
    # binding host devices/libraries). NVIDIA gets its full integration
    # (devices, libraries, configs); AMD and Intel only need their /dev/dri
    # render nodes bound: the guest's own Mesa ships the ICD descriptors that
    # name its drivers.
    has_nvidia = False
    want_mesa = False
    if not (IS_TERMUX or minimal or skip_extra_mounts or dist_type == "termux") and not arch.needs_emulation(guest_arch):
        has_nvidia = detect_nvidia_gpu()
        want_mesa = not has_nvidia

    user_spec = login_user
    if dist_type == "termux":
        if selected_user:
            user = _resolve_login_user(container_name, selected_user)
            login_uid, login_gid, groups = user["uid"], user["gid"], user["groups"]
            login_home = user["home"]
        else:
            login_uid, login_gid, groups = _termux_guest_identity(container_name)
            login_home = TERMUX_HOME
        login_wd = login_wd or login_home
        child_env = _build_termux_env(
            rootfs, image_env, extra_env, minimal, skip_extra_mounts, container_name=hostname_arg
        )
        if selected_user and not minimal and "HOME" not in user_keys:
            child_env["HOME"] = login_home
        if IS_TERMUX and not skip_extra_mounts:
            _prepare_termux_cache(container_name)

        if run_inner is not None:
            inner = run_inner
        else:
            inner = [f"{TERMUX_PREFIX}/bin/login"]
            if login_cmd:
                inner += ["-c", shlex.join(login_cmd)]
    else:
        user = _resolve_login_user(container_name, user_spec)
        login_user = user["name"]

        if use_shared_home and not minimal:
            try:
                if IS_TERMUX:
                    owner_ids = (0, 0) if login_user == "root" else termux_home_owner_ids()
                else:
                    host_home = resolve_host_home(login_user)
                    if not host_home or not os.path.isdir(host_home):
                        raise ChrootDistroError(
                            f"cannot determine host home for --shared-home with user {quote_path(login_user)}. "
                            "Run via sudo from your normal user account or pass --bind HOST_HOME:GUEST_HOME."
                        )
                    st = os.stat(host_home)
                    owner_ids = (st.st_uid, st.st_gid)
                user = _align_login_account(
                    container_name, user_spec, user, owner_ids=owner_ids, shared_home=True, state_fd=state_fd
                )
            except OSError as exc:
                warn(f"cannot align user for shared home: {quote_path(str(exc))}")
        elif not minimal and shift is None:
            user = _align_login_account(container_name, user_spec, user, state_fd=state_fd)

        login_uid = user["uid"]
        login_gid = user["gid"]
        groups = user["groups"]
        login_home = user["home"]

        if login_home and login_home != "/":
            _prepare_guest_directories(container_name, [login_home], int(login_uid), int(login_gid), home=True)

        login_wd = login_wd or login_home
        child_env = _build_normal_env(
            rootfs, image_env, login_user, login_home, extra_env, minimal, skip_extra_mounts, container_name=hostname_arg
        )

        if run_inner is not None:
            inner = run_inner
        else:
            login_shell = _check_shell_available(rootfs, image_config, image_shell, user["shell"], container_name)
            inner = [login_shell, "-c", shlex.join(login_cmd)] if login_cmd else [login_shell, "-l"]

    if not minimal:
        try:
            live_nodename = os.uname().nodename
        except OSError:
            live_nodename = ""
        with _open_setup_rootfs(container_name) as root_fd:
            if root_fd is not None:
                ensure_hosts_entry(root_fd, _safe_hostname(hostname_arg), live_nodename)

    # Android paranoid-network: socket() needs AID_INET (3003) / AID_NET_RAW
    # (3004) in the supplementary groups, or all networking fails.
    if IS_TERMUX and not skip_extra_mounts and not minimal:
        groups = list(groups)
        for net_gid in ("3003", "3004"):
            if net_gid not in groups:
                groups.append(net_gid)

    append_termux_bin = IS_TERMUX and not skip_extra_mounts and not minimal and "PATH" not in user_keys
    if append_termux_bin:
        termux_bin = f"{TERMUX_PREFIX}/bin"
        components = [c for c in child_env.get("PATH", "").split(":") if c and c != termux_bin]
        components.append(termux_bin)
        child_env["PATH"] = ":".join(components)

    if run_inner is None:
        profile_env = {key: value for key, value in child_env.items() if key in user_keys}
        with _open_setup_rootfs(container_name) as root_fd:
            if root_fd is not None:
                inject_env_profile(
                    root_fd,
                    profile_env,
                    force_keys=user_keys,
                    guest_prefix=TERMUX_PREFIX if dist_type == "termux" else "",
                    owner_uid=int(login_uid),
                    owner_gid=int(login_gid),
                    append_termux_bin=append_termux_bin and dist_type == "normal",
                )

    desktop = DisplaySetup()
    cookie: list[XauthEntry] = []
    if shared_display and dist_type == "normal" and not minimal:
        if IS_TERMUX:
            desktop = resolve_display_env(user_keys, termux_prefix=TERMUX_PREFIX, shared_tmp=shared_tmp)
        else:
            desktop = resolve_display_env(user_keys)
            xauth = desktop.env.pop("XAUTHORITY", "")
            x_display = child_env.get("DISPLAY") if "DISPLAY" in user_keys else desktop.env.get("DISPLAY")
            if x_display:
                if local_display_number(x_display) is not None:
                    if "DISPLAY" in user_keys and "XAUTHORITY" not in user_keys:
                        xauth = resolve_host_x11_env(desktop.runtime_source, display=x_display).get("XAUTHORITY", "")
                    if xauth:
                        cookie = read_display_cookie(xauth, desktop.runtime_source, x_display)
                        if not cookie:
                            warn(f"Could not read an X11 cookie for display {quote_path(x_display)}.")
                elif xauth and "DISPLAY" not in user_keys and (source := remote_xauthority_source(xauth, desktop.runtime_source)):
                    info = _source_info(source)
                    if info is not None and stat.S_ISREG(info.st_mode):
                        desktop.binds[(source, source)] = info
                        desktop.env["XAUTHORITY"] = source
            if desktop.env.get("DBUS_SESSION_BUS_ADDRESS") and login_uid is not None:
                invoking_uid = resolve_invoking_uid()
                if int(login_uid) != invoking_uid:
                    warn(
                        f"Guest UID {login_uid} differs from desktop UID {invoking_uid}. "
                        f"Use a guest account with UID {invoking_uid} to access the host session bus."
                    )
        child_env.update(desktop.env)

    # Decide the effective namespace state up front: only the mount namespace
    # is mandatory; everything else warns and proceeds.
    use_namespaces = use_ns_requested and not minimal
    # has_userns decides the capability drop further down.
    has_userns = False
    if use_namespaces:
        probe_result = isolation.probe_isolation(shifted=True) if shift is not None else isolation.probe_isolation()
        if probe_result.missing_mandatory:
            if shift is not None:
                raise NamespaceError("Cannot safely enter the shifted rootfs without a mount namespace.")
            if max_isolation:
                warn(
                    "Mount namespace (CLONE_NEWNS) is not supported on this "
                    "kernel. This is the minimum requirement for namespace "
                    "isolation. Continuing with a chroot and restricted host sharing. "
                    "The guest shares the host PID and mount namespaces."
                )
            else:
                warn(
                    "Mount namespace unavailable on this kernel (missing: --mount). Falling back to non-isolated login."
                )
            use_namespaces = False
        else:
            has_userns = probe_result.has_userns

    optional_sources = set(bindings.best_effort_bind_sources())
    resolved_binds, recursive_targets = bindings.get_bindings(
        rootfs=rootfs,
        minimal=minimal,
        isolated=skip_extra_mounts,
        max_isolation=isolated,
        use_namespaces=use_namespaces,
        use_userns=has_userns,
        shared_home=use_shared_home,
        shared_tmp=shared_tmp,
        shared_display=shared_display,
        display_binds=desktop.binds,
        resolved_custom_binds=custom_binds,
        login_home=login_home or "/root",
        login_user=login_user,
        dist_type=dist_type,
        nvidia_integration=has_nvidia,
        mesa_integration=want_mesa,
        guest_arch=guest_arch,
        optional_sources=optional_sources,
    )
    display_source_stats = {src: info for (src, _), info in desktop.binds.items()}

    if login_wd:
        login_wd = _translate_host_path_to_guest(login_wd, rootfs, resolved_binds)

    fallback_workdir = None
    if run_inner is None:
        fallback_workdir = (image_workdir if default_workdir else None) or "/"
        fallback_workdir = _translate_host_path_to_guest(fallback_workdir, rootfs, resolved_binds)

    chroot_config = build_chroot_config(
        rootfs=rootfs,
        login_uid=login_uid,
        login_gid=login_gid,
        groups=groups,
        workdir=login_wd,
        inner_cmd=inner,
        is_run=run_inner is not None,
        fallback_workdir=fallback_workdir,
    )

    resolved_bind_options = {target: bindings._split_bind_spec(spec)[2] for target, spec in custom_binds.items()}

    if isolated:
        session_env = {}
    elif run_inner is not None:
        # A `run` inherits the recorded env but never adds to it: --env given to
        # one command must not reach a later login.
        _stored_env = live_opts.get("custom_env") if live_opts is not None else None
        session_env = _stored_env if isinstance(_stored_env, dict) else {}
    else:
        session_env = persistable_env(extra_env)

    # What the container is configured for once this session is in: the union of
    # what it was already running with and what this session brought.
    current_opts: dict[str, object] = {
        "shared_display": shared_display,
        "shared_tmp": shared_tmp,
        "shared_home": use_shared_home,
        "use_namespaces": use_namespaces,
        "isolated": max_isolation,
        "minimal": minimal,
        "custom_env": session_env,
    }

    try:
        host_mounts_exist = bool(mount_manager.get_active_mounts(rootfs, include_root=True))
        namespace.check_isolation_conflicts(
            container_name,
            use_namespaces=use_namespaces,
            host_mounts_exist=host_mounts_exist,
            max_isolation=max_isolation and use_namespaces,
            state_fd=state_fd,
        )
    except NamespaceError as exc:
        crit_error(str(exc))
        sys.exit(1)

    added: list[str] = []
    retained: set[str] = set()
    active_mounts: set[str] = set()
    if mount_state is None:
        session.save_mount_state(container_name, state_fd, session.MountState(generation, None, None, pending=True))
    else:
        session_stop.mark_pending(container_name, state_fd, mount_state)
    try:
        if mount_state is None:
            if use_namespaces:
                if shift is None:
                    holder = namespace.acquire_holder(
                        container_name, rootfs=rootfs if max_isolation else None, state_fd=state_fd, target_rootfs=rootfs,
                    )
                else:
                    holder = namespace.acquire_holder(
                        container_name, rootfs=rootfs, state_fd=state_fd, shift=shift,
                        prepare_shifted=partial(isolation.prepare_shifted_mounts, mapping=shift),
                    )
                isolation.finalize_holder(holder, container_name, hostname=hostname_arg, state_fd=state_fd)
                has_userns = bool(holder.ns_flags & CLONE_NEWUSER)
            else:
                namespace.write_isolation_mode(container_name, namespace.ISOLATION_MODE_HOST, state_fd=state_fd)
            with _open_setup_rootfs(container_name) as root_fd:
                if root_fd is not None:
                    if shift is None:
                        write_resolv_conf(rootfs, root_fd=root_fd, same_mount=True)
                    else:
                        write_resolv_conf(rootfs, root_fd=root_fd, same_mount=True, owner=(shift.uid, shift.gid))
            _prepare_guest_directories(container_name, image_volumes, chroot_config.uid or 0, chroot_config.gid or 0)

            non_dev_binds, dev_binds = isolation.split_dev_binds(resolved_binds, rootfs)
            if holder is None:
                mount_manager.ensure_rootfs_exec(rootfs)
            added.extend(isolation.apply_bind_mounts(
                rootfs, non_dev_binds, holder=holder, use_userns=has_userns,
                bind_options=resolved_bind_options, best_effort_sources=frozenset(optional_sources),
                source_stats=display_source_stats, recursive_targets=tuple(recursive_targets),
            ))

            if IS_TERMUX and shared_tmp and dist_type != "termux" and login_user != "root" and not skip_extra_mounts and not minimal:
                host_tmp = os.path.join(TERMUX_PREFIX, "tmp")
                with contextlib.suppress(OSError):
                    if not os.stat(host_tmp).st_mode & 0o002:
                        warn(
                            f"{host_tmp} is not world-writable; guest user "
                            f"'{login_user}' may not be able to write to the "
                            f"shared /tmp. Run 'chmod 1777 {host_tmp}' if intended."
                        )

            try:
                host_dev = False if shift is not None else isolation.apply_special_mounts(
                    rootfs, holder, max_isolation=isolated, minimal=minimal, use_userns=has_userns
                )
            except (OSError, RuntimeError) as exc:
                if _can_fall_back_to_old_isolated(max_isolation, args):
                    raise _MaxIsolationFallback(str(exc)) from exc
                raise ChrootDistroError(f"Failed to apply special mounts: {exc}") from exc
            if dev_binds:
                added.extend(isolation.apply_bind_mounts(
                    rootfs, dev_binds, holder=holder, use_userns=has_userns,
                    bind_options=resolved_bind_options, best_effort_sources=frozenset(optional_sources), host_dev=host_dev is not False,
                    source_stats=display_source_stats,
                ))
        else:
            stored = live_opts or {}
            if (
                max_isolation != bool(stored.get("isolated"))
                or use_namespaces != bool(stored.get("use_namespaces"))
                or minimal != bool(stored.get("minimal"))
            ):
                raise NamespaceError(
                    f"Container '{container_name}' is running with a different isolation mode. "
                    f"Run '{PROGRAM_NAME} unmount {container_name}' first."
                )
            if use_namespaces:
                if holder is None or (holder.record is not None and holder.record.maximum != max_isolation):
                    raise NamespaceError(
                        f"Container '{container_name}' has no compatible namespace holder. "
                        f"Run '{PROGRAM_NAME} unmount {container_name}' first."
                    )
                has_userns = bool(holder.ns_flags & CLONE_NEWUSER)

            rootfs_real = os.path.realpath(rootfs)
            active_mounts = {
                os.path.join(rootfs, os.path.relpath(target, rootfs_real)) if target.startswith(rootfs_real + os.sep)
                else target
                for target in mount_manager.get_active_mounts(rootfs, holder=holder)
            }
            retained = active_mounts.intersection(live_custom_binds)
            host_dev = stored.get("host_dev") is not False
            for src, dst in resolved_binds:
                if src in display_source_stats and dst not in custom_binds and any(
                    dst.startswith(target + os.sep) for target in active_mounts
                ):
                    continue
                if dst in active_mounts:
                    if dst in custom_binds and dst not in retained:
                        warn(f"An active session already mounts {quote_path(dst)}. The requested bind was ignored.")
                    continue
                if any(target.startswith(dst + os.sep) for target in active_mounts):
                    warn(f"Skipping bind at {quote_path(dst)} because it would cover a live mount.")
                    continue
                try:
                    added.extend(isolation.apply_bind_mounts(
                        rootfs, [(src, dst)], holder=holder, use_userns=has_userns, host_dev=host_dev,
                        bind_options=resolved_bind_options, recursive_targets=tuple(recursive_targets),
                        best_effort_sources=frozenset({src}), source_stats=display_source_stats,
                    ))
                except MountRollbackError:
                    added.append(dst)
                    raise

        if has_nvidia:
            mounted = active_mounts.union(added)
            if is_wsl():
                wsl_is_mounted = any(src == WSL_LIB_ROOT and dst in mounted for src, dst in resolved_binds)
                if wsl_is_mounted:
                    with _open_setup_rootfs(container_name) as root_fd:
                        if root_fd is not None:
                            setup_ldconfig_for_wsl(root_fd)
                    if "LD_LIBRARY_PATH" not in user_keys:
                        current = child_env.get("LD_LIBRARY_PATH", "")
                        wsl_lib = f"{WSL_LIB_ROOT}/lib"
                        if wsl_lib not in current.split(":"):
                            child_env["LD_LIBRARY_PATH"] = f"{current}:{wsl_lib}" if current else wsl_lib
                enable_nvidia = wsl_is_mounted
            else:
                enable_nvidia = any(src.startswith("/dev/nvidia") and dst in mounted for src, dst in resolved_binds)
            if enable_nvidia:
                for key, val in nvidia_env_vars().items():
                    if key not in user_keys:
                        child_env[key] = val

        visible = visible_display_endpoints(rootfs, holder, desktop.endpoints)
        for key in desktop.endpoints.keys() - visible:
            child_env.pop(key, None)
            warn(f"Could not share the selected {key} socket with the guest.")
            if key == "DISPLAY":
                cookie = []

        if cookie and login_uid is not None:
            guest_xauth = provision_guest_xauthority(
                rootfs, holder, entries=cookie, guest_uid=int(login_uid), guest_gid=int(login_gid),
            ) if host_dev is False else None
            if guest_xauth:
                child_env["XAUTHORITY"] = guest_xauth
            else:
                warn("Could not copy the X11 cookie into the guest's private /dev.")

        if mount_state is None and image_ports:
            log_info(f"Image declares exposed ports: {quote_path(', '.join(image_ports))}")
        current_opts["host_dev"] = host_dev is not False
        saved = retained.union(added)
        current_opts["custom_binds"] = [spec for dst, spec in custom_binds.items() if dst in saved]
    except BaseException as exc:
        _rollback_start(container_name, rootfs, state_fd, holder, mount_state, added)
        if mount_state is None and isinstance(exc, NamespaceError):
            if shift is not None:
                raise
            if _can_fall_back_to_old_isolated(max_isolation, args):
                raise _MaxIsolationFallback(str(exc)) from exc
            crit_error(str(exc))
            sys.exit(1)
        raise
    holder_generation = holder.record.generation if holder is not None and holder.record is not None else None
    committed = session.MountState(
        generation, holder_generation, current_opts,
        retain_detached=mount_state.retain_detached if mount_state is not None else False,
    )
    return _PreparedLogin(
        chroot_config, child_env, holder, has_userns, committed, mount_state, added, login_user, isolated, minimal,
        shift is not None,
    )


def _command_login_inner_once(container_name: str, args) -> None:
    if not container_is_installed(container_name):
        crit_error(f"container '{container_name}' is not installed.")
        sys.exit(1)
    loaded = getattr(args, "_run_manifest", None)
    manifest, image_config = loaded if loaded is not None else read_runtime_manifest(container_name)
    image_env = runtime_env(image_config)
    run_inner = getattr(args, "_run_inner", None)
    detached = bool(getattr(args, "detach", False) and run_inner is not None)
    no_new_privs = getattr(args, "no_new_privs", False)
    detached_result: tuple[int, str] | None = None
    exit_code = 0
    with contextlib.ExitStack() as startup:
        state_fd = startup.enter_context(session.lock(container_name))
        root_fd = open_container_rootfs(container_name)
        startup.callback(os.close, root_fd)
        root_info = os.fstat(root_fd)
        expected_root = (root_info.st_dev, root_info.st_ino)
        shift = read_owner_map(root_fd)
        if shift is None:
            prepared = _prepare_login(container_name, args, state_fd, manifest, image_config, image_env)
        else:
            try:
                prepared = _prepare_login(container_name, args, state_fd, manifest, image_config, image_env, shift=shift)
            except (NamespaceError, _MaxIsolationFallback) as exc:
                raise ShiftedStartupError(str(exc)) from exc
        config, holder = prepared.config, prepared.holder
        handle: SessionHandle | None = None
        waiting = False
        published = False
        started = False

        def publish(pid: int) -> None:
            nonlocal handle, published, waiting
            if storage_identity(container_name, state_fd)[2:] != list(expected_root):
                raise ChrootDistroError(f"The root filesystem changed for container '{container_name}'.")
            handle = register_session(
                container=container_name,
                state_fd=state_fd,
                generation=prepared.mounts.generation,
                kind="run" if run_inner is not None else "login",
                command_argv=config.command,
                user=prepared.user,
                isolated=prepared.isolated,
                minimal=prepared.minimal,
                detached=detached,
                pid=pid,
            )
            mount_state = replace(prepared.mounts, retain_detached=True) if detached else prepared.mounts
            session.save_mount_state(container_name, state_fd, mount_state)
            published = True
            if not detached:
                waiting = True
                startup.close()

        try:
            if detached:
                detached_result = _run_detached(
                    container_name, state_fd, prepared, on_ready=publish, no_new_privs=no_new_privs,
                    expected_root=expected_root,
                )
                started = True
            elif holder is None:
                exit_code = chroot_and_run(
                    config.rootfs,
                    config.command,
                    uid=config.uid,
                    gid=config.gid,
                    groups=config.groups,
                    workdir=config.workdir,
                    fallback_workdir=config.fallback_workdir,
                    env=prepared.env,
                    drop_caps=not prepared.has_userns,
                    no_new_privs=no_new_privs,
                    on_ready=publish,
                    expected_root=expected_root,
                ).returncode
            else:
                shifted = prepared.shifted

                def enter() -> None:
                    enter_chroot(
                        os.curdir if shifted else config.rootfs,
                        uid=config.uid,
                        gid=config.gid,
                        groups=config.groups,
                        workdir=config.workdir,
                        fallback_workdir=config.fallback_workdir,
                        drop_caps=not prepared.has_userns,
                        no_new_privs=no_new_privs,
                        regain_ids=prepared.has_userns and not shifted,
                        expected_root=expected_root,
                        shifted=shifted,
                    )

                def join_guest(flags: int) -> None:
                    if shifted:
                        holder.enter(flags, regain_ids=False, guest_root=config.rootfs)
                    else:
                        holder.enter(flags, regain_ids=False)

                exit_code = enter_and_run_with_pty(
                    holder.pid,
                    holder._live_ns_flags(),
                    config.command,
                    env=prepared.env,
                    setup=enter,
                    join=join_guest,
                    on_ready=publish,
                )
        except BaseException as exc:
            if detached and published and not isinstance(exc.__cause__, DetachedLaunchError):
                started = True
            raise
        finally:
            if waiting and handle is not None:
                _exit_teardown(container_name, config.rootfs, handle)
            elif not started:
                if handle is not None:
                    handle.close()
                _rollback_start(
                    container_name, config.rootfs, state_fd, holder, prepared.previous_mounts, prepared.added,
                )

    if detached_result is not None:
        child_pid, log_path = detached_result
        log_info(f"Container '{container_name}' started in background (PID {child_pid}).")
        log_info(f"Output is being written to: {quote_path(log_path)}")
        log_info(f"Stop it with: {PROGRAM_NAME} kill {container_name}")
    elif exit_code:
        sys.exit(128 - exit_code if exit_code < 0 else exit_code)


def _run_detached(
    container_name: str,
    state_fd: int,
    prepared: _PreparedLogin,
    *,
    on_ready: Callable[[int], None],
    no_new_privs: bool,
    expected_root: tuple[int, int],
) -> tuple[int, str]:
    """Open the append log before starting the background guest."""
    from chroot_distro.syscalls._constants import CLONE_NEWPID

    config, holder = prepared.config, prepared.holder
    shifted = prepared.shifted

    def join_holder() -> None:
        assert holder is not None
        if shifted:
            holder.enter(ns_flags, regain_ids=False, guest_root=config.rootfs)
        else:
            holder.enter(ns_flags, regain_ids=False)

    def become_guest() -> None:
        enter_chroot(
            os.curdir if shifted else config.rootfs,
            uid=config.uid,
            gid=config.gid,
            groups=config.groups,
            workdir=config.workdir,
            fallback_workdir=config.fallback_workdir,
            drop_caps=not prepared.has_userns,
            no_new_privs=no_new_privs,
            regain_ids=prepared.has_userns and not shifted,
            expected_root=expected_root,
            shifted=shifted,
        )

    try:
        with contextlib.ExitStack() as stack:
            ns_flags = holder._live_ns_flags() if holder is not None else 0
            log_path = container_log_path(container_name)
            log_fd = open_container_log(container_name, state_fd=state_fd)
            stack.callback(os.close, log_fd)
            devnull = stack.enter_context(open(os.devnull, "rb"))
            child_pid = spawn_detached(
                config.command,
                env=prepared.env,
                stdin_fd=devnull.fileno(),
                stdout_fd=log_fd,
                stderr_fd=log_fd,
                enter_namespaces=join_holder if holder is not None else None,
                fork_for_pid=bool(ns_flags & CLONE_NEWPID),
                setup=become_guest,
                on_ready=on_ready,
            )
            with contextlib.suppress(OSError):
                stack.close()
    except OSError as exc:
        raise ChrootDistroError(f"detached command for '{container_name}': {quote_path(str(exc))}") from exc
    return child_pid, log_path


__all__ = ("command_login",)
