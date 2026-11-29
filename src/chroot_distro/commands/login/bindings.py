# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Name the mounts a session needs; mount nothing.

`get_bindings` returns (host source, resolved target inside the rootfs) pairs plus
the guest paths whose propagation must become rslave, and `get_special_mounts`
returns the filesystems mounted by type instead. `helpers/mount_manager.py` and
`helpers/isolation.py` are what act on either list. The masked and read-only
path tables live here too: docker-default's sets, applied where the guest path
resolves, so a mode whose filesystem does not carry the entry skips it.

Order in the bind list is significant: a parent (`/data`, `$PREFIX`) has to come
before anything beneath it, because a parent mounted later shadows the children
already there, which leaves them unreachable and breaks the unmount sweep.

`/dev` and `/sys` are never bound: every mode mounts a fresh tmpfs `/dev` with
the minimal device nodes and a fresh read-only sysfs (runc/moby's default
shape). When the kernel or SELinux refuses a fresh mount, the caller falls back
to the host bind on its own and warns; that fallback is failure handling, not a
mode, so there is no option for it.

Three host paths are never bound, each for its own reason. `/proc`, because a
fresh procfs is mounted instead. `/run`, because `--shared-display` binds the
individual sockets it needs. `/dev/ptmx`, because binding the host's leaked devpts
state and exhausted the host's pty pool; the `newinstance` devpts supplies the
guest's ptys.

Max isolation returns nothing at all, with one kernel-forced exception: under a
user namespace a fresh sysfs is refused, so `/sys` comes in as a recursive rslave
bind, the only /sys mount the kernel permits there.

Every guest destination goes through `passwd.resolve_rootfs_path`, so a symlink
the image ships cannot redirect a mount out of the rootfs. A custom `--bind` may
override a default on a destination conflict (Docker's `--volume` semantics) but
never the guest root or protected pseudo-filesystem paths. `select_custom_binds` settles
the same conflict between sessions rather than within one, and there the live
container wins: its mount is already made, so a newcomer asking for that guest
path from another source is told its spec is ignored. `best_effort_bind_sources`
names the sources whose failure is a warning rather than an abort, all of them
Android integration extras: some vendor kernels reject a single-file bind, and
losing one costs only getprop or /sdcard inside the guest.

`dist_type == "termux"` is a guest shipping its own Termux tree, so the host's
`/data/data/com.termux` and `$PREFIX` are withheld from it while the Android
system paths are not.
"""

import logging
import os
from dataclasses import dataclass

from chroot_distro.commands.login.passwd import resolve_host_home, resolve_rootfs_path
from chroot_distro.constants import (
    IS_TERMUX,
    TERMUX_APP_PACKAGE,
    TERMUX_HOME,
    TERMUX_PREFIX,
)
from chroot_distro.helpers import nvidia as nvidia_helper

log = logging.getLogger(__name__)


def _split_bind_spec(spec: str) -> tuple[str, str, str]:
    """Split a --bind spec into (host_src, guest_dst, options).

    Accepted forms:
      - ``/host``                       -> (/host, /host, "")
      - ``/host:/guest``                -> (/host, /guest, "")
      - ``/host:/guest:ro``             -> (/host, /guest, "ro")
      - ``/host:/guest:ro,nosuid``      -> (/host, /guest, "ro,nosuid")

    Only the first two colons are treated as field separators; everything
    after the second colon is the options field (commas separate options).
    """
    parts = spec.split(":", 2)
    if len(parts) == 1:
        return parts[0], parts[0], ""
    if len(parts) == 2:
        return parts[0], parts[1], ""
    return parts[0], parts[1], parts[2]


_PROTECTED_BIND_TREES = ("/proc", "/sys", "/dev/pts", "/dev/shm", "/dev/ptmx", "/dev/fd")
_PROTECTED_BIND_PATHS = frozenset({"/", "/dev", "/dev/stdin", "/dev/stdout", "/dev/stderr"})


def _protected_bind_path(path: str) -> bool:
    return path in _PROTECTED_BIND_PATHS or any(
        path == protected or path.startswith(protected + "/") for protected in _PROTECTED_BIND_TREES
    )


def select_custom_binds(rootfs: str, own: list[str], live: dict[str, str] | None = None) -> dict[str, str]:
    """Select one custom bind spec per resolved target, keeping live claims."""
    def resolve(specs: list[str]) -> dict[str, str]:
        resolved = {}
        for spec in specs:
            src, dst, options = _split_bind_spec(spec)
            if not os.path.exists(src):
                log.warning("Custom bind source does not exist: %s (skipping)", src)
                continue
            try:
                target = resolve_rootfs_path(rootfs, dst)
            except OSError as exc:
                log.warning("Custom bind destination %r could not be resolved: %s", dst, exc)
                continue
            requested = os.path.normpath("/" + dst.lstrip("/"))
            effective = "/" + os.path.relpath(target, rootfs).strip("/") if target != rootfs else "/"
            if _protected_bind_path(requested) or _protected_bind_path(effective):
                log.warning("Custom bind destination %r conflicts with a protected mount", dst)
                continue
            resolved[target] = f"{os.path.realpath(src)}:{effective}:{options}"
        return resolved

    selected = dict(live or {})
    for target, spec in resolve(own).items():
        if target not in selected:
            selected[target] = spec
        elif selected[target] != spec:
            log.warning("An active session already binds this destination, ignoring %r", spec)
    return selected


@dataclass
class SpecialMount:
    """A filesystem mounted by type rather than bound: usbfs, binfmt_misc,
    cgroup, devpts, tmpfs inside the chroot.

    *target* is an absolute guest path, not yet prefixed with the rootfs.
    *check* names a string that must appear in /proc/filesystems for the
    mount to be attempted, and *optional* turns a failure into a warning.
    """

    fstype: str
    source: str
    target: str
    options: str = ""
    mkdir: bool = True
    check: str = ""
    optional: bool = True


def _fs_supported(fstype: str) -> bool:
    """Return True if the kernel reports support for the given filesystem type."""
    try:
        with open("/proc/filesystems") as f:
            return fstype in f.read()
    except OSError:
        return False


def _usb_specials() -> list[SpecialMount]:
    """Mount usbfs at /dev/bus/usb if kernel + hardware support it.

    Skipped when the host already carries /dev/bus/usb: it arrived with the
    host /dev on kernels that register one, and a fresh usbfs over it is
    pointless. Android kernels without one get a fresh mount so guest tools
    can enumerate USB devices.
    """
    if os.path.isdir("/dev/bus/usb"):
        return []

    if not IS_TERMUX:
        return []

    if not _fs_supported("usbfs"):
        log.debug("USB: kernel does not support usbfs, skipping")
        return []

    # No active USB host controller -> nothing to enumerate anyway.
    usb_sys = "/sys/bus/usb/devices"
    try:
        has_controller = any(e.startswith("usb") for e in os.listdir(usb_sys))
    except OSError:
        has_controller = False

    if not has_controller:
        log.debug("USB: no active USB host controller found in %s", usb_sys)
        return []

    # gid=5 is the "tty" group on Android; devmode=0664 gives group rw.
    return [
        SpecialMount(
            fstype="usbfs",
            source="usbfs",
            target="/dev/bus/usb",
            options="devmode=0664,devgid=5",
            mkdir=True,
            check="usbfs",
            optional=True,
        )
    ]


def _binfmt_misc_special(*, fresh_proc: bool = True, use_userns: bool = False) -> SpecialMount | None:
    """Mount binfmt_misc inside the chroot when the kernel supports it.

    Never under a user namespace: since Linux 6.7 the entries hang off the user
    namespace and one without its own mount inherits its nearest ancestor's, so
    a fresh instance here would hand the session an empty set and shadow the
    QEMU handler a foreign-arch guest needs. *fresh_proc*=False skips the mount
    when the host already has one.
    """
    if use_userns:
        log.debug("binfmt_misc: not mounted, so the user namespace inherits the host's entries")
        return None

    if not fresh_proc and os.path.exists("/proc/sys/fs/binfmt_misc/register"):
        return None

    if not _fs_supported("binfmt_misc"):
        log.debug("binfmt_misc: not in /proc/filesystems, skipping")
        return None

    return SpecialMount(
        fstype="binfmt_misc",
        source="binfmt_misc",
        target="/proc/sys/fs/binfmt_misc",
        options="",
        mkdir=False,  # the fresh procfs provides the binfmt_misc mountpoint stub
        check="binfmt_misc",
        optional=True,
    )


# docker-default's masked set a file is covered
# by a /dev/null bind, a directory by a read-only tmpfs.
_MASKED_PATHS: tuple[str, ...] = (
    "/proc/acpi",
    "/proc/asound",
    "/proc/interrupts",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/sched_debug",
    "/proc/scsi",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/sys/devices/virtual/powercap",
    "/sys/firmware",
)


def masked_paths() -> list[str]:
    """The masked set plus one thermal_throttle dir per configured CPU."""
    paths = list(_MASKED_PATHS)
    for n in range(os.sysconf("SC_NPROCESSORS_CONF") or 1):
        paths.append(f"/sys/devices/system/cpu/cpu{n}/thermal_throttle")
    return paths


# docker-default's read-only set: a bind of the path onto itself, remounted ro.
READONLY_PATHS: tuple[str, ...] = (
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/sysrq-trigger",
)


# (relative path, major, minor, mode) nodes for the fresh tmpfs /dev.
DEFAULT_DEV_NODES: tuple[tuple[str, int, int, int], ...] = (
    ("null", 1, 3, 0o666),
    ("zero", 1, 5, 0o666),
    ("full", 1, 7, 0o666),
    ("random", 1, 8, 0o666),
    ("urandom", 1, 9, 0o666),
    ("tty", 5, 0, 0o666),
)


def get_special_mounts(
    rootfs: str,
    *,
    isolated: bool = False,
    max_isolation: bool = False,
    use_userns: bool = False,
    enable_usb: bool = True,
    enable_binfmt: bool = True,
) -> list[SpecialMount]:
    """Return the special filesystem mounts to apply after bind mounts.

    Every mode gets the runc/moby default set: a fresh tmpfs /dev (populated
    with DEFAULT_DEV_NODES by the caller), a fresh read-only sysfs, a fresh
    procfs, a newinstance devpts and a fresh /dev/shm. The host /dev and /sys
    are bound only by the caller's failure fallback, never from this list. No
    tmpfs is overmounted on /tmp or /run here: it would hide the display
    socket binds applied earlier.
    """
    specials: list[SpecialMount] = []

    specials.append(
        SpecialMount(
            fstype="tmpfs",
            source="tmpfs",
            target="/dev",
            options="mode=0755,size=64M,nosuid",
            mkdir=True,
            optional=False,
        )
    )

    # Fresh read-only sysfs. Skipped under a user namespace: the kernel EPERMs
    # a fresh sysfs without an owned netns, so the caller binds the host /sys
    # recursively instead.
    if not use_userns:
        specials.append(
            SpecialMount(
                fstype="sysfs",
                source="sysfs",
                target="/sys",
                options="ro,nosuid,nodev,noexec",
                mkdir=True,
                check="sysfs",
                optional=True,
            )
        )

    # Fresh procfs in every mode (the host /proc is never bind-mounted).
    # nosuid,nodev,noexec are plain VFS flags applied in every mode; hidepid=2
    # is gated on max isolation because it only means anything with a PID
    # namespace. Without one the procfs still shows the host's global PIDs.
    proc_options = "hidepid=2,nosuid,nodev,noexec" if max_isolation else "nosuid,nodev,noexec"
    specials.append(
        SpecialMount(
            fstype="proc",
            source="proc",
            target="/proc",
            options=proc_options,
            mkdir=True,
            check="proc",
            optional=False,
        )
    )

    # Fresh `newinstance` devpts: on Android the on-disk /dev/pts nodes carry
    # the wrong device major, so glibc's ttyname() fails on the inherited pty
    # ("Inappropriate ioctl for device"). A fresh instance hands out ptys
    # with matching nodes; /dev/ptmx is pointed at it by the caller.
    specials.append(
        SpecialMount(
            fstype="devpts",
            source="devpts",
            target="/dev/pts",
            options="gid=5,mode=620,ptmxmode=0666,newinstance,nosuid,noexec",
            mkdir=True,
            check="devpts",
            optional=False,  # PTYs are required for a functional chroot login
        )
    )

    if enable_usb:
        specials.extend(_usb_specials())

    specials.append(
        SpecialMount(
            fstype="tmpfs",
            source="tmpfs",
            target="/dev/shm",
            options="size=256M,mode=1777,nosuid,nodev,noexec",
            mkdir=True,
            optional=True,
        )
    )

    if enable_binfmt:
        sm = _binfmt_misc_special(fresh_proc=True, use_userns=use_userns)
        if sm:
            specials.append(sm)

    return specials


def dalvik_cache_bindings() -> list[tuple[str, str]]:
    """Return list of (source, target) tuples for host Android Dalvik/ART caches.

    These are Android-system caches, not the Termux app's private data,
    so both normal-type and termux-type guests get them.
    """
    binds: list[tuple[str, str]] = []
    if not IS_TERMUX:
        return binds

    for path in (
        "/data/app",
        "/data/dalvik-cache",
        "/data/misc/apexdata/com.android.art/dalvik-cache",
    ):
        try:
            real = os.path.realpath(path)
        except OSError:
            continue
        if not os.path.exists(real):
            continue
        if os.path.isdir(real):
            mode = oct(os.stat(real).st_mode)[-1]
            if mode in ("1", "5", "7"):
                binds.append((real, real))
    return binds


def termux_app_bindings() -> list[tuple[str, str]]:
    """Return list of (source, target) tuples for Termux app private directories.

    Normal-type containers only: a termux-type guest must not see the
    host's /data/data/com.termux, so this is never called for it.
    """
    binds: list[tuple[str, str]] = []
    if not IS_TERMUX:
        return binds

    apps_dir = f"/data/data/{TERMUX_APP_PACKAGE}/files/apps"
    if os.path.isdir(apps_dir):
        binds.append((apps_dir, apps_dir))

    cache_dir = f"/data/data/{TERMUX_APP_PACKAGE}/cache"
    if os.path.isdir(cache_dir):
        binds.append((cache_dir, cache_dir))

    return binds


def storage_bindings() -> list[tuple[str, str]]:
    """Return list of (source, target) tuples for Android shared storage."""
    binds: list[tuple[str, str]] = []
    if not IS_TERMUX:
        return binds

    if os.access("/storage", os.R_OK):
        binds.append(("/storage", "/storage"))
        if os.access("/storage/emulated/0", os.R_OK):
            binds.append(("/storage/emulated/0", "/sdcard"))
            binds.append(("/storage/emulated/0", "/mnt/sdcard"))
    else:
        for p in ("/storage/self/primary", "/storage/emulated/0", "/sdcard"):
            if os.access(p, os.R_OK):
                binds.extend(
                    [
                        (p, "/mnt/sdcard"),
                        (p, "/sdcard"),
                        (p, "/storage/emulated/0"),
                        (p, "/storage/self/primary"),
                    ]
                )
                break
    return binds


def system_bindings() -> list[tuple[str, str]]:
    """Return list of (source, target) tuples for Android system paths reachable by the guest."""
    binds: list[tuple[str, str]] = []
    if not IS_TERMUX:
        return binds

    for path in (
        "/apex",
        "/odm",
        "/product",
        "/system",
        "/system_ext",
        "/vendor",
        "/linkerconfig/ld.config.txt",
        "/linkerconfig/com.android.art/ld.config.txt",
        "/plat_property_contexts",
        "/property_contexts",
    ):
        try:
            real = os.path.realpath(path)
        except OSError:
            continue
        if not os.path.exists(real):
            continue
        if os.path.isdir(real):
            mode = oct(os.stat(real).st_mode)[-1]
            if mode in ("1", "5", "7"):
                binds.append((real, real))
        elif os.path.isfile(real):
            try:
                with open(real, "rb") as fh:
                    fh.read(1)
                binds.append((real, real))
            except OSError as exc:
                log.debug("File %s not readable, skipping binding: %s", real, exc)
    return binds


def best_effort_bind_sources() -> frozenset[str]:
    """Sources whose bind failure is non-fatal (warn + skip).

    Android integration extras only: some vendor kernels reject single binds
    (file bind -> EINVAL on 3.4), and losing these just degrades getprop,
    /sdcard etc. inside the guest.
    """
    srcs: set[str] = set()
    for fn in (dalvik_cache_bindings, storage_bindings, system_bindings, termux_app_bindings):
        srcs.update(src for src, _ in fn())
    return frozenset(srcs)


def get_bindings(
    rootfs: str,
    *,
    minimal: bool = False,
    isolated: bool = False,
    max_isolation: bool = False,
    use_namespaces: bool | None = None,
    use_userns: bool = False,
    shared_home: bool = False,
    shared_tmp: bool = False,
    shared_display: bool = False,
    display_auth_binds: list[str] | None = None,
    display_socket_binds: list[str] | None = None,
    custom_binds: list[str] | None = None,
    resolved_custom_binds: dict[str, str] | None = None,
    login_home: str = "/root",
    login_user: str = "root",
    dist_type: str = "normal",
    nvidia_integration: bool = False,
    mesa_integration: bool = False,
) -> tuple[list[tuple[str, str]], list[str]]:
    """Assemble all (source, target_in_rootfs) bind mounts based on configurations.

    Returns:
        Bind pairs ordered parent first, and display targets that need a
        recursive bind even when they live outside `/run`.

    /dev and /sys are never in the list: every mode mounts fresh
    pseudo-filesystems from get_special_mounts(), and the caller's failure
    fallback binds the host trees itself.
    """
    binds = []
    rslave_targets: list[str] = []

    if use_namespaces is None:
        use_namespaces = isolated

    if max_isolation:
        return ([], [])

    if minimal:
        return ([], [])

    if IS_TERMUX and not isolated:
        # Parents (/data, TERMUX_PREFIX) MUST be bound before child paths:
        # a later parent mount shadows earlier children, making them
        # unreachable and breaking umount on cleanup.
        if dist_type != "termux":
            if os.path.isdir("/data"):
                binds.append(("/data", "/data"))
            if os.path.exists(TERMUX_PREFIX):
                binds.append((TERMUX_PREFIX, TERMUX_PREFIX))

        # /dev/binder is a symlink into /dev/binderfs, a separate mount the
        # fresh tmpfs /dev does not contain. termux-api binaries need it for
        # clipboard and notifications. The caller defers every bind under
        # /dev until the tmpfs is up (isolation.split_dev_binds).
        if os.path.isdir("/dev/binderfs"):
            binds.append(("/dev/binderfs", "/dev/binderfs"))

        # Dalvik/ART caches and shared storage are host-domain Android
        # paths bound for both distro types in the default mode.
        for src, dst in dalvik_cache_bindings():
            binds.append((src, dst))
        for src, dst in storage_bindings():
            binds.append((src, dst))

        # Android system dirs (/apex, /system, /vendor, …) for BOTH dist
        # types: a termux-type guest ships fake /system stubs, but on a real
        # Android host it must see the device's real /system so termux-exec
        # and getprop work.
        for src, dst in system_bindings():
            binds.append((src, dst))

        # Termux app's private dirs. A termux-type guest ships its own
        # /data/data/com.termux and must never see the host's.
        if dist_type != "termux":
            for src, dst in termux_app_bindings():
                binds.append((src, dst))

    host_home = resolve_host_home(login_user)

    should_share = shared_home
    if should_share:
        if IS_TERMUX and shared_home:
            if os.path.isdir(TERMUX_HOME) and login_home:
                binds.append((TERMUX_HOME, login_home))
        elif host_home and os.path.isdir(host_home) and login_home:
            binds.append((host_home, login_home))

    if IS_TERMUX:
        if shared_tmp and dist_type != "termux":
            host_tmp = f"{TERMUX_PREFIX}/tmp"
            if os.path.exists(host_tmp):
                binds.append((host_tmp, "/tmp"))
    else:
        # /tmp stays the image's own directory by default; bind the host /tmp
        # only when the user explicitly opts in with --shared-tmp.
        if shared_tmp and os.path.exists("/tmp"):
            binds.append(("/tmp", "/tmp"))

    if IS_TERMUX:
        if shared_display and dist_type != "termux":
            host_x11 = f"{TERMUX_PREFIX}/tmp/.X11-unix"
            if os.path.exists(host_x11):
                binds.append((host_x11, "/tmp/.X11-unix"))
    else:
        if shared_display:
            x11_path = "/tmp/.X11-unix"
            if os.path.exists(x11_path):
                binds.append((x11_path, x11_path))

    # The user's XDG_RUNTIME_DIR is bound whole and recursively so session
    # sockets created after the mount stay visible.
    if not IS_TERMUX and shared_display and display_socket_binds:
        bound_srcs = {src for src, _ in binds}
        for path in display_socket_binds:
            if path not in bound_srcs and os.path.exists(path):
                binds.append((path, path))
                bound_srcs.add(path)
                if os.path.isdir(path):
                    rslave_targets.append(os.path.join(rootfs, path.lstrip("/")))

    if not IS_TERMUX and shared_display and display_auth_binds:
        bound_srcs = {src for src, _ in binds}
        for path in display_auth_binds:
            if os.path.exists(path) and path not in bound_srcs:
                binds.append((path, path))
                bound_srcs.add(path)

    if mesa_integration and not nvidia_integration:
        # /dev/dri render nodes (and /dev/dxg on WSL) used to arrive with the
        # host /dev bind; the fresh tmpfs /dev does not have them.
        for src, dst in nvidia_helper.find_mesa_device_nodes():
            binds.append((src, dst))

    if nvidia_integration:
        nvidia_binds, _nvidia_env = nvidia_helper.get_nvidia_integration(rootfs)
        # Deduplicated by destination, never by source: one host library is the
        # file behind every one of its guest names (libfoo.so, libfoo.so.1,
        # libfoo.so.1.2.3), and dropping the repeats loses the soname a loader
        # actually opens.
        bound_dsts = {"/" + dst.strip("/") for _src, dst in binds}
        for src, dst in nvidia_binds:
            norm_dst = "/" + dst.strip("/")
            if norm_dst not in bound_dsts and os.path.exists(src):
                binds.append((src, dst))
                bound_dsts.add(norm_dst)

    selected = resolved_custom_binds if resolved_custom_binds is not None else select_custom_binds(rootfs, custom_binds or [])
    resolved_binds = {}
    recursive_targets = []
    for src, dst in binds:
        try:
            resolved_dst = resolve_rootfs_path(rootfs, dst)
        except OSError as exc:
            log.warning("Bind destination %r could not be resolved: %s", dst, exc)
            continue
        if _protected_bind_path("/" + os.path.relpath(resolved_dst, rootfs).strip("/")) or resolved_dst == rootfs:
            log.warning("Bind destination %r conflicts with a protected mount", dst)
            continue
        if any(resolved_dst == target or resolved_dst.startswith(target + os.sep) for target in selected):
            continue
        resolved_binds[resolved_dst] = src
        if os.path.join(rootfs, dst.lstrip("/")) in rslave_targets:
            recursive_targets.append(resolved_dst)

    for target, spec in selected.items():
        resolved_binds[target] = _split_bind_spec(spec)[0]
    ordered = sorted(resolved_binds, key=lambda target: target.count(os.sep))
    return [(resolved_binds[target], target) for target in ordered], recursive_targets
