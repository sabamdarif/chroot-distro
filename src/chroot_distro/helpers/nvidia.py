# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Host NVIDIA driver integration: what to bind, and what to set, for a GPU guest.

Ported from the NVIDIA integration in distrobox's `distrobox-init`
(https://github.com/89luca89/distrobox), created by Luca Di Maio and licensed
GPL-3.0, then rewritten for chroot-distro's bind lists and path mapping.

A proprietary NVIDIA userspace has to match the kernel module. The host's
libraries, ICD descriptors and CLI tools are bound in where needed, and `_host_lib_to_guest_path` remaps each one onto the library
directory `_guest_library_dirs` found in the image (multiarch, lib64, or plain
lib) for the file's own ELF machine and class. The ELF header is needed because no host
layout puts it in the directory name the same way: Debian keeps both in
`/usr/lib/<triplet>`, Fedora keeps 64-bit in `/usr/lib64` and 32-bit in
`/usr/lib`, Arch keeps 64-bit in `/usr/lib` and 32-bit in `/usr/lib32`. WSL2 is
the second supported shape, where the libraries live under `/usr/lib/wsl` and
that whole directory is bound instead.

WSL loader configuration resolves guest parent symlinks inside a pinned rootfs
and publishes through the opened parent. An existing entry is never replaced,
including one created while the new configuration is being written.

Three exclusions are the load-bearing part, and each one is a guest that broke:

* the vendor-neutral GLVND and GBM dispatch names (`_GLVND_NEUTRAL_BASENAMES`)
  belong to the container's own stack and are never bound, since the host copies
  are usually symlinks into vendor-specific targets and shadowing the guest's
  real file corrupts its loader;
* a source without a matching ELF header is skipped, and a symlink is resolved so what lands in the guest is the file and
  not a dangling name;
* configuration is bound from an explicit list of known ICD and Xorg paths, never
  from a walk of `/etc` matching the name "nvidia", which would carry unrelated
  host files into the container.

A guest path that already holds something is left alone, since a parent bind or
the image's own package may provide it, but a zero-byte one is this program's own
leftover: `mount_manager` creates an empty file as a bind target and the unmount
leaves it, so treating that as the image's library would starve every session
after the first. The native binds preserve the host's soname aliases.
WSL sessions add the bound directory to the guest loader search path.
"""

from __future__ import annotations

import contextlib
import fnmatch
import glob
import logging
import os
import re
import stat
from collections.abc import Iterator

from chroot_distro import dirfd
from chroot_distro.arch import ELF_CLASS, arch_from_header, get_device_cpu_arch
from chroot_distro.atomic import atomic_write
from chroot_distro.helpers.tar_extract import safe_resolve_parts_at
from chroot_distro.paths import open_guest_regular

log = logging.getLogger(__name__)

WSL_LIB_ROOT = "/usr/lib/wsl"


def is_wsl() -> bool:
    """Return True when running inside WSL2."""
    try:
        with open("/proc/version") as f:
            version_str = f.read().lower()
        return "microsoft" in version_str or "wsl" in version_str
    except OSError:
        return False


def _is_character_device(path: str) -> bool:
    try:
        return stat.S_ISCHR(os.stat(path, follow_symlinks=False).st_mode)
    except OSError:
        return False


def _numbered_devices(prefix: str) -> Iterator[str]:
    for path in sorted(glob.glob(prefix + "[0-9]*")):
        suffix = path.removeprefix(prefix)
        if suffix.isascii() and suffix.isdecimal() and _is_character_device(path):
            yield path


def detect_nvidia_gpu() -> bool:
    """Require a native GPU node or WSL's GPU node and NVIDIA userspace."""
    if is_wsl():
        return _is_character_device("/dev/dxg") and any(
            _is_wsl_nvidia_library(path)
            for path in glob.glob(f"{WSL_LIB_ROOT}/lib/libcuda.so*")
        )
    return next(_numbered_devices("/dev/nvidia"), None) is not None


def _is_wsl_nvidia_library(path: str) -> bool:
    return os.path.isfile(path) and _library_arch(path) == get_device_cpu_arch()


def find_mesa_device_nodes() -> list[tuple[str, str]]:
    """Return DRM device nodes and WSL's /dev/dxg when present."""
    devices = [*_numbered_devices("/dev/dri/card"), *_numbered_devices("/dev/dri/renderD")]
    if _is_character_device("/dev/dxg"):
        devices.append("/dev/dxg")
    return [(dev, dev) for dev in devices]


def find_nvidia_device_nodes() -> list[tuple[str, str]]:
    """Return native NVIDIA devices and the Mesa devices on hybrid hosts."""
    devices = [*_numbered_devices("/dev/nvidia")]
    devices.extend(
        path for path in ("/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia-uvm-tools", "/dev/nvidia-modeset")
        if _is_character_device(path)
    )
    return [(dev, dev) for dev in devices] + find_mesa_device_nodes()


_NVIDIA_LIB_PATTERNS = (
    "*lib*nvidia*.so*",
    "*nvidia*.so*",
    "libcuda*.so*",
    "libnvcuvid*",
    "libnvoptix*",
)

# The patterns as one alternation, so a basename is tested against all of them in
# a single match: a merged-usr host keeps six figures of files under /usr/lib and
# a separate pass per pattern over that tree costs seconds.
_NVIDIA_LIB_RE = re.compile("|".join(fnmatch.translate(pattern) for pattern in _NVIDIA_LIB_PATTERNS))

# Vendor-neutral GLVND dispatch libraries. These are provided by the
# container's own Mesa/GLVND stack and must NEVER be bound from the host:
# the host copies are frequently symlinks resolving to vendor-specific
# targets, and shadowing the guest's real files (or leaving an empty stub)
# corrupts its loader ("libGL.so is empty, not checked").
_GLVND_NEUTRAL_BASENAMES = (
    "libGL.so",
    "libEGL.so",
    "libGLX.so",
    "libGLESv1_CM.so",
    "libGLESv2.so",
    "libOpenGL.so",
    "libGLdispatch.so",
    "libgbm.so",
)


def _is_glvnd_neutral(path: str) -> bool:
    """Return True for vendor-neutral GLVND/GBM dispatch library names."""
    base = os.path.basename(path)
    return any(base == name or base.startswith(name + ".") for name in _GLVND_NEUTRAL_BASENAMES)


_MULTIARCH = {
    "x86_64": "x86_64-linux-gnu",
    "i686": "i386-linux-gnu",
    "aarch64": "aarch64-linux-gnu",
    "arm": "arm-linux-gnueabihf",
    "riscv64": "riscv64-linux-gnu",
}
_COMPAT32 = {"x86_64": "i686", "aarch64": "arm"}
_HOST_LIB_DIRS = (
    *(f"/usr/lib/{name}/" for name in _MULTIARCH.values()),
    "/usr/lib64/", "/usr/lib32/", "/usr/lib/",
)
_HOST_LIB_ROOTS = ("/usr/lib", "/usr/lib32", "/usr/lib64")


def _guest_directory_exists(root_fd: int, path: str) -> bool:
    try:
        parts = safe_resolve_parts_at(root_fd, path.split("/"))
        if not parts:
            return False
        os.close(dirfd.descend_at(root_fd, parts))
        return True
    except OSError:
        return False


def _guest_library_dirs(root_fd: int, guest_arch: str) -> dict[str, str]:
    """Map the primary and installed compatibility ABIs to guest directories."""
    triplet = _MULTIARCH.get(guest_arch)
    multiarch = f"/usr/lib/{triplet}/"
    primary = multiarch if triplet and _guest_directory_exists(root_fd, multiarch) else "/usr/lib/"
    if primary == "/usr/lib/" and ELF_CLASS.get(guest_arch) == 2 and _guest_directory_exists(root_fd, "/usr/lib64"):
        primary = "/usr/lib64/"
    dirs = {guest_arch: primary}
    if compat := _COMPAT32.get(guest_arch):
        choices: tuple[str, ...] = (f"/usr/lib/{_MULTIARCH[compat]}/", "/usr/lib32/")
        if primary == "/usr/lib64/":
            choices = (*choices, "/usr/lib/")
        for path in choices:
            if _guest_directory_exists(root_fd, path):
                dirs[compat] = path
                break
    return dirs


def _library_arch(path: str) -> str:
    try:
        with open(path, "rb") as fh:
            return arch_from_header(fh.read(20))
    except OSError:
        return ""


def _host_lib_to_guest_path(host_path: str, guest_dir: str) -> str:
    for host_dir in _HOST_LIB_DIRS:
        if host_path.startswith(host_dir):
            return guest_dir + host_path[len(host_dir):]
    return host_path


def _guest_ships_library(root_fd: int, guest_path: str) -> bool:
    """Empty bind placeholders do not count as guest libraries."""
    try:
        fd = open_guest_regular(root_fd, guest_path)
        try:
            return os.fstat(fd).st_size > 0
        finally:
            os.close(fd)
    except OSError:
        return False


def _walk_host_libraries() -> Iterator[str]:
    """Yield vendor library names once per real directory in the library trees."""
    roots = tuple(dict.fromkeys(os.path.realpath(root) for root in _HOST_LIB_ROOTS))
    walked: set[str] = set()
    for root in _HOST_LIB_ROOTS:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=True):
            canonical = os.path.realpath(dirpath)
            if canonical in walked or not any(
                canonical == base or canonical.startswith(base + "/") for base in roots
            ):
                dirnames.clear()
                continue
            walked.add(canonical)
            dirnames.sort()
            for name in sorted(filenames):
                if _NVIDIA_LIB_RE.match(name):
                    yield os.path.join(dirpath, name)


def find_nvidia_libraries(rootfs: str, guest_arch: str) -> list[tuple[str, str]]:
    """Bind each vendor soname to the directory for its ELF machine and class."""
    binds: list[tuple[str, str]] = []
    seen_guests: set[str] = set()
    architectures: dict[str, str] = {}

    with contextlib.ExitStack() as stack:
        try:
            root_fd = dirfd.opendir(rootfs)
        except OSError:
            return binds
        stack.callback(os.close, root_fd)
        guest_dirs = _guest_library_dirs(root_fd, guest_arch)
        for lib_path in _walk_host_libraries():
            if _is_glvnd_neutral(lib_path):
                continue
            real_path = os.path.realpath(lib_path)
            if real_path not in architectures:
                architectures[real_path] = _library_arch(real_path) if os.path.isfile(real_path) else ""
            guest_dir = guest_dirs.get(architectures[real_path])
            if guest_dir is None:
                continue
            guest_path = _host_lib_to_guest_path(lib_path, guest_dir)
            if guest_path in seen_guests or _guest_ships_library(root_fd, guest_path):
                continue
            seen_guests.add(guest_path)
            binds.append((real_path, guest_path))
    return binds


def find_wsl_libraries() -> list[tuple[str, str]]:
    """Find WSL-specific NVIDIA/D3D12 libraries to bind-mount.

    On WSL2, the critical GPU libraries live under ``/usr/lib/wsl/lib/``
    and driver directories under ``/usr/lib/wsl/drivers/``. We bind the
    entire ``/usr/lib/wsl`` directory so both are accessible.
    """
    if not os.path.isdir(WSL_LIB_ROOT):
        return []

    return [(WSL_LIB_ROOT, WSL_LIB_ROOT)]


def find_nvidia_configs() -> list[tuple[str, str]]:
    """Find NVIDIA configuration and ICD descriptor files on the host.

    Returns ``(host_path, guest_path)`` pairs; guest paths equal host paths.
    """
    binds: list[tuple[str, str]] = []

    # Only these known ICD/EGL/Vulkan config paths are bound, never a full
    # /etc walk matching on the name "nvidia", which would leak unrelated host
    # files (logs, backups, credentials) into the container.
    config_globs = (
        "/usr/share/glvnd/egl_vendor.d/10_nvidia.json",
        "/usr/share/egl/egl_external_platform.d/10_nvidia_wayland.json",
        "/usr/share/egl/egl_external_platform.d/15_nvidia_gbm.json",
        "/usr/share/vulkan/icd.d/nvidia_icd*.json",
        "/usr/share/vulkan/icd.d/nvidia_layers.json",
        "/usr/share/vulkan/implicit_layer.d/nvidia_layers.json",
        "/etc/OpenCL/vendors/nvidia.icd",
        "/usr/share/nvidia/nvoptix.bin",
        "/usr/share/X11/xorg.conf.d/10-nvidia.conf",
        "/usr/share/X11/xorg.conf.d/nvidia-drm-outputclass.conf",
    )
    for pattern in config_globs:
        for path in glob.glob(pattern):
            if os.path.isfile(path) and (path, path) not in binds:
                binds.append((path, path))

    return binds


def find_nvidia_binaries() -> list[tuple[str, str]]:
    """Find NVIDIA CLI tools (nvidia-smi, etc.) on the host.

    Returns ``(host_path, guest_path)`` pairs. A search directory that is only
    another name for one already walked (`/bin` -> `/usr/bin` on a merged-usr
    host) is skipped, so one tool does not arrive under four guest paths.
    """
    binds: list[tuple[str, str]] = []
    search_dirs = ("/usr/bin", "/usr/sbin", "/bin", "/sbin")
    seen_dirs: set[str] = set()

    for d in search_dirs:
        if not os.path.isdir(d):
            continue
        real_dir = os.path.realpath(d)
        if real_dir in seen_dirs:
            continue
        seen_dirs.add(real_dir)
        try:
            for entry in os.listdir(d):
                if "nvidia" in entry.lower():
                    full = os.path.join(d, entry)
                    if os.path.isfile(full):
                        real = os.path.realpath(full) if os.path.islink(full) else full
                        binds.append((real, full))
        except OSError:
            continue

    # WSL nvidia-smi is inside /usr/lib/wsl/lib/
    wsl_smi = "/usr/lib/wsl/lib/nvidia-smi"
    if os.path.isfile(wsl_smi):
        binds.append((wsl_smi, "/usr/bin/nvidia-smi"))

    return binds


def nvidia_env_vars() -> dict[str, str]:
    """Return environment variables to enable GPU rendering.

    On WSL2: sets ``GALLIUM_DRIVER=d3d12`` for Mesa's D3D12 backend.
    On native: sets PRIME offload variables for the NVIDIA proprietary driver.
    """
    env: dict[str, str] = {}

    if is_wsl():
        env["GALLIUM_DRIVER"] = "d3d12"
        env["MESA_D3D12_DEFAULT_DEVICE_TYPE"] = "GPU"
        env["LIBGL_ALWAYS_SOFTWARE"] = "0"
    else:
        env["__NV_PRIME_RENDER_OFFLOAD"] = "1"
        env["__GLX_VENDOR_LIBRARY_NAME"] = "nvidia"

    return env


def setup_ldconfig_for_wsl(root_fd: int) -> None:
    """Ensure ``/usr/lib/wsl/lib`` is in the guest's ldconfig search path.

    Creates ``/etc/ld.so.conf.d/wsl-nvidia.conf`` inside the rootfs
    if it doesn't already exist, so that ``ldconfig`` picks up the
    WSL GPU libraries.
    """
    try:
        with contextlib.ExitStack() as stack:
            parts = safe_resolve_parts_at(root_fd, ("etc", "ld.so.conf.d"))
            if parts is None:
                return
            parent_fd = dirfd.descend_at(root_fd, parts, create=True, same_mount=True)
            stack.callback(os.close, parent_fd)
            if dirfd.exists_at(parent_fd, "wsl-nvidia.conf"):
                return
            with atomic_write("wsl-nvidia.conf", dir_fd=parent_fd, mode=0o644, replace=False) as f:
                f.write(f"{WSL_LIB_ROOT}/lib\n")
        log.debug("Created guest WSL NVIDIA ldconfig configuration")
    except FileExistsError:
        pass
    except OSError as e:
        log.debug("Failed to create WSL ldconfig config: %s", e)


def get_nvidia_integration(
    rootfs: str,
    guest_arch: str = "",
) -> tuple[list[tuple[str, str]], dict[str, str]]:
    """Return everything needed to integrate host NVIDIA drivers into the chroot.

    Returns:
        ``(bind_mounts, env_vars)`` where *bind_mounts* is a list of
        ``(host_path, guest_path)`` pairs and *env_vars* is a dict of
        environment variables to inject.

    Call this only after ``detect_nvidia_gpu()`` returns True.
    """
    binds: list[tuple[str, str]] = []
    env = nvidia_env_vars()

    binds.extend(find_nvidia_device_nodes())

    if is_wsl():
        wsl_binds = find_wsl_libraries()
        binds.extend(wsl_binds)
    else:
        binds.extend(find_nvidia_libraries(rootfs, guest_arch or get_device_cpu_arch()))

    binds.extend(find_nvidia_configs())

    binds.extend(find_nvidia_binaries())

    seen: set[tuple[str, str]] = set()
    unique_binds: list[tuple[str, str]] = []
    for pair in binds:
        if pair not in seen:
            seen.add(pair)
            unique_binds.append(pair)

    log.debug(
        "NVIDIA integration: %d bind mounts, %d env vars",
        len(unique_binds),
        len(env),
    )

    return unique_binds, env
