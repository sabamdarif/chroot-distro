# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Install a container from a registry image, a URL, or a local archive.

An `http://` or `https://` prefix selects a URL. A leading `/`, `./`, `../` or `~`
selects a local file. Otherwise a recognized archive suffix selects a local file
unless the input is a valid tagged registry reference. Registry references are
validated before deriving a name or taking a lock. Archives use the filename or
URL path with the longest recognized suffix stripped. A source without an
inferable name requires `--name`. Archives can supply a registry tag for reset.

The container and rootfs are pinned for marker, metadata, extraction and guest
configuration writes. Registry metadata is resolved before taking the container
lock or creating its tree. Existing names permit only same-repository,
same-architecture replacement, with tags allowed to change. Missing source
metadata refuses replacement. Publish and sync the marker before creating or
clearing a rootfs, and save the source before applying layers. A retry clears
only children of the pinned rootfs. Completion checks storage identities and
syncs marker removal, attempting restoration if finalization fails. Reset retains
the old manifest until replacement. Registry reinstallation downloads missing
layers before marking and clearing an existing rootfs.

An archive downloaded from a URL stays on one anonymous file descriptor from
download through extraction.

`build` calls `command_install` with a single reference string, while the CLI parser
hands it a list. `reset` calls `_run_install` with an already validated registry reference.
"""

import contextlib
import json
import os
import re
import sys
from urllib.parse import urlsplit

if sys.version_info >= (3, 14):
    import tarfile
else:
    from backports.zstd import tarfile
import tempfile

from chroot_distro import dirfd
from chroot_distro.arch import get_device_cpu_arch, normalize_arch, platform_from_arch
from chroot_distro.atomic import atomic_write
from chroot_distro.commands.install_local import install_from_archive, install_from_local_file
from chroot_distro.commands.login import find_login_shell
from chroot_distro.commands.login.env import image_config_from_manifest, manifest_has_command
from chroot_distro.commands.login.passwd import read_account_records
from chroot_distro.constants import (
    BASE_CACHE_DIR,
    DEFAULT_LAYER_DOWNLOAD_WORKERS,
    IS_TERMUX,
    PROGRAM_NAME,
    layer_download_workers,
)
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.helpers.android import configure_android_rootfs
from chroot_distro.helpers.docker import (
    InvalidReferenceError,
    derive_alias,
    parse_reference,
    parse_tag_reference,
    pull_image,
    resolve_image,
    with_explicit_tag,
)
from chroot_distro.helpers.docker.cache import open_cache_directory
from chroot_distro.helpers.docker.pull import ResolvedImage
from chroot_distro.helpers.download import MAX_METADATA_BYTES, download_file
from chroot_distro.helpers.install_state import (
    clear_incomplete_rootfs,
    create_install_rootfs,
    finish_install,
    prepare_reinstall,
    validate_image_config_maps,
    write_incomplete_marker,
)
from chroot_distro.helpers.rootfs import (
    register_android_ids,
    write_hosts,
    write_resolv_conf,
)
from chroot_distro.locking import ContainerLock
from chroot_distro.message import C, crit_error, is_quiet, log_error, log_info, msg, quote_path, warn
from chroot_distro.names import is_valid_name, require_valid_name
from chroot_distro.paths import (
    container_incomplete_marker,
    container_manifest,
    container_rootfs,
    open_container_dir,
    read_container_manifest,
)
from chroot_distro.progress import clear_bar
from chroot_distro.syscalls.mount import fd_path

# Compound OCI extensions must precede their plain tar suffixes.
_ARCHIVE_EXTS = (
    ".oci.tar.zstd",
    ".oci.tar.bz2",
    ".oci.tar.lzma",
    ".oci.tar.zst",
    ".oci.tar.xz",
    ".oci.tar.gz",
    ".oci.tar",
    ".tar.zstd",
    ".tar.zst",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tbz2",
    ".tar.xz",
    ".txz",
    ".tar.lzma",
    ".tlzma",
    ".tzst",
    ".tar",
)


def _is_local_path(ref: str) -> bool:
    """Return True if ref should be treated as a local file path."""
    if _is_url(ref):
        return False
    if ref.startswith(("/", "./", "../", "~")):
        return True
    if not ref.lower().endswith(_ARCHIVE_EXTS):
        return False
    if ":" in ref.rsplit("/", 1)[-1]:
        try:
            parse_tag_reference(ref)
        except InvalidReferenceError:
            pass
        else:
            return False
    return True


def _normalize_local_path(path: str) -> str:
    """Expand user and recover from accidental leading dots before absolute paths."""
    expanded = os.path.expanduser(path)
    if not os.path.isfile(expanded) and expanded.startswith("./"):
        cleaned = "/" + expanded.lstrip("./")
        if os.path.isfile(cleaned):
            return cleaned
    return expanded


def _is_url(ref: str) -> bool:
    """Return True if ref is an HTTP/HTTPS URL."""
    return ref.startswith(("http://", "https://"))


def _derive_local_name(path: str) -> str:
    """Derive a container alias from an archive filename."""
    base = os.path.basename(path)
    low = base.lower()
    for ext in _ARCHIVE_EXTS:
        if low.endswith(ext):
            base = base[: -len(ext)]
            break
    base = re.sub(r"[^a-z0-9_.\-]", "-", base.lower())
    base = re.sub(r"^[^a-z0-9]+", "", base)
    return re.sub(r"-{2,}", "-", base).strip("-")


def command_install(args) -> None:
    """Install one or more containers from Docker images, URLs, or local archives."""
    refs = args.image_ref if isinstance(args.image_ref, list) else [args.image_ref]
    custom_container_name = getattr(args, "custom_container_name", None)

    if len(refs) > 1 and custom_container_name:
        crit_error("'--name' cannot be used when installing multiple images.")
        sys.exit(1)

    for ref in refs:
        _install_one(ref, args, custom_container_name)


def _install_one(image_ref: str, args, custom_container_name) -> None:
    """Install a single container from a Docker image, URL, or local archive."""

    if custom_container_name is not None and not custom_container_name:
        crit_error("container name can't be empty.")
        sys.exit(1)

    if custom_container_name:
        require_valid_name(custom_container_name)

    device_arch = get_device_cpu_arch()
    raw_arch = getattr(args, "override_arch", None)
    if raw_arch:
        dist_arch = normalize_arch(raw_arch)
        if dist_arch is None:
            crit_error(
                f"unknown architecture '{quote_path(raw_arch)}'. "
                f"Valid values: aarch64, arm, i686, riscv64, x86_64 "
                f"(or Docker format: linux/arm64, linux/amd64, "
                f"linux/arm/v7, linux/386, linux/riscv64)."
            )
            sys.exit(1)
    else:
        dist_arch = device_arch

    local_path = _normalize_local_path(image_ref) if _is_local_path(image_ref) else None
    url = image_ref if _is_url(image_ref) else None

    # Anything else is an image reference, and one Docker would refuse is refused
    # here, before a container name is derived from it or a lock taken: `Ubuntu`
    # used to reach the registry as a name no client can use.
    if local_path is None and url is None:
        try:
            parse_reference(image_ref)
        except InvalidReferenceError as exc:
            crit_error(f"cannot install '{quote_path(image_ref)}': {exc}.")
            sys.exit(1)

    install_name = _resolve_install_name(
        image_ref,
        local_path,
        url,
        custom_container_name,
    )

    insecure = getattr(args, "insecure", False)

    resolved = None
    if local_path is None and url is None:
        try:
            resolved = resolve_image(image_ref, platform_from_arch(dist_arch), insecure=insecure, refresh=True)
            validate_image_config_maps(resolved[0].config.get("config") or {})
        except (OSError, RuntimeError, ValueError) as exc:
            log_error(f"Failed to install: {exc}")
            sys.exit(1)

    with ContainerLock(install_name, exclusive=True, command="install"):
        _run_install(
            install_name, image_ref, local_path, url, dist_arch, insecure=insecure,
            require_platform=bool(raw_arch), resolved=resolved,
        )


def _resolve_install_name(image_ref, local_path, url, custom_container_name):
    """Decide the on-disk container name. Exits on unresolvable cases."""
    if local_path is not None:
        if not os.path.isfile(local_path):
            crit_error(f"local file '{quote_path(local_path)}' does not exist or is not a regular file.")
            sys.exit(1)
        if custom_container_name:
            return custom_container_name
        derived = _derive_local_name(local_path)
        if not derived or not is_valid_name(derived):
            crit_error(
                f"cannot determine a valid container name from "
                f"'{quote_path(os.path.basename(local_path))}'. "
                f"Specify the name with '--name NAME'."
            )
            sys.exit(1)
        return derived

    if url is not None:
        try:
            source = urlsplit(url)
            host = source.hostname
            _ = source.port
            if not host or not host.isprintable() or any(char.isspace() for char in host):
                raise ValueError
        except ValueError:
            crit_error("invalid archive URL. Specify an HTTP or HTTPS URL with a valid host and port.")
            sys.exit(1)
        if custom_container_name:
            return custom_container_name
        derived = _derive_local_name(source.path)
        if not derived or not is_valid_name(derived):
            crit_error("cannot determine a valid container name from the URL path. Specify the name with '--name NAME'.")
            sys.exit(1)
        return derived

    derived = custom_container_name if custom_container_name else derive_alias(image_ref)
    if not is_valid_name(derived):
        crit_error(f"cannot derive a valid container name from '{image_ref}'. Specify the name with '--name NAME'.")
        sys.exit(1)
    return derived


_HINT_WIDTH = len("Run entrypoint:")


def _hint(label: str, command: str) -> None:
    msg(f"{C['CYAN']}{label:<{_HINT_WIDTH}} {C['GREEN']}{command}{C['RST']}")


def _print_start_hints(install_name: str, container_fd: int, rootfs_fd: int) -> None:
    """Print the commands that work on an installed tree.

    A rootfs with no shell takes the image's own Entrypoint/Cmd only, so a
    login line there would name a command that always fails.
    """
    login_shell = "/bin/sh"
    with contextlib.suppress(OSError, ValueError):
        records = read_account_records(rootfs_fd, "passwd")
        login_shell = next((r[6].strip() for r in records if len(r) > 6 and r[0] == "root"), "") or login_shell

    config = {}
    with contextlib.suppress(OSError, ValueError, RecursionError):
        leaf = os.path.basename(container_manifest(install_name))
        fd, _ = dirfd.open_regular_at(container_fd, leaf, os.O_RDONLY)
        with os.fdopen(fd, "rb") as manifest:
            data = manifest.read(MAX_METADATA_BYTES + 1)
        if len(data) <= MAX_METADATA_BYTES:
            config = image_config_from_manifest(json.loads(data))

    if find_login_shell(fd_path(rootfs_fd), config, login_shell) is not None:
        _hint("Start shell:", f"{PROGRAM_NAME} login {install_name}")
    if manifest_has_command(config):
        _hint("Run entrypoint:", f"{PROGRAM_NAME} run {install_name}")


def _validate_reinstall_source(name: str, image_ref: str, arch: str, container_fd: int) -> None:
    try:
        saved = read_container_manifest(name, dir_fd=container_fd)
        raw_ref = saved.get("image_ref")
        if not isinstance(raw_ref, str):
            raise ValueError("image reference is unavailable")
        old = parse_reference(raw_ref)
        new = parse_reference(image_ref)
        if old.registry:
            old = parse_reference(f"{old.registry.lower()}/{old.repo}")
        if new.registry:
            new = parse_reference(f"{new.registry.lower()}/{new.repo}")
        saved_arch = saved.get("arch")
        if not isinstance(saved_arch, str) or normalize_arch(saved_arch) != arch:
            raise ValueError("architecture differs or is unavailable")
        if (old.registry, old.repo) != (new.registry, new.repo):
            raise ValueError("image repository differs")
        if saved.get("manifest") is not None and not isinstance(saved["manifest"], dict):
            raise ValueError("image manifest must be an object")
        validate_image_config_maps(image_config_from_manifest(saved))
    except (OSError, ValueError, RuntimeError, RecursionError) as exc:
        raise RuntimeError(
            f"container '{name}' already exists with a different or unverifiable image source. "
            "Use a different name or remove it first."
        ) from exc


def _save_install_manifest(container_fd: int, leaf: str, image_ref: str, arch: str, metadata: dict) -> None:
    data = {
        "image_ref": image_ref,
        "arch": metadata.get("arch") or arch,
        "manifest": metadata.get("manifest") or {},
        "image_config": metadata.get("image_config") or {},
    }
    validate_image_config_maps(image_config_from_manifest(data))
    with atomic_write(leaf, mode=0o644, dir_fd=container_fd) as stream:
        json.dump(data, stream, indent=2)


def _run_install(
    install_name: str,
    image_ref: str,
    local_path,
    url,
    dist_arch: str,
    insecure: bool = False,
    *,
    require_platform: bool = False,
    reset_from: tuple[int, int | None] | None = None,
    resolved: ResolvedImage | None = None,
) -> None:
    """Install under the container lock, optionally replacing a pinned rootfs."""
    quiet = is_quiet()
    rootfs_dir = container_rootfs(install_name)
    incomplete_marker = container_incomplete_marker(install_name)

    marker = os.path.basename(incomplete_marker)
    rootfs_leaf = os.path.basename(rootfs_dir)
    manifest_leaf = os.path.basename(container_manifest(install_name))
    container_fd = None
    rootfs_fd = None
    occupied = False
    interrupted = False
    try:
        if reset_from is not None and resolved is None:
            resolved = resolve_image(image_ref, platform_from_arch(dist_arch), insecure=insecure, refresh=True)
            validate_image_config_maps(resolved[0].config.get("config") or {})
        if reset_from is None:
            container_fd = open_container_dir(install_name, create=True)
            occupied = bool(dirfd.listdir_at(container_fd))
            try:
                dirfd.lstat_at(container_fd, marker)
            except FileNotFoundError:
                incomplete = False
            else:
                incomplete = True
            with contextlib.suppress(FileNotFoundError):
                rootfs_fd = dirfd.opendir_at(container_fd, rootfs_leaf)
        else:
            container_fd = os.dup(reset_from[0])
            if reset_from[1] is not None:
                rootfs_fd = os.dup(reset_from[1])
            incomplete = True

        if reset_from is None and occupied:
            if local_path is not None or url is not None:
                raise RuntimeError(f"container '{install_name}' already exists; archive source identity is unverifiable.")
            _validate_reinstall_source(install_name, image_ref, dist_arch, container_fd)
            prepare_reinstall(install_name, container_fd, rootfs_fd)
        if rootfs_fd is not None:
            warn(f"Reinstalling '{install_name}' replaces its rootfs. Local changes and installed packages will be lost.")

        if local_path is not None:
            log_info(f"Installing from '{quote_path(os.path.basename(local_path))}' as '{install_name}'...")
        elif url is not None:
            log_info(f"Installing archive from URL as '{install_name}'...")
        else:
            display_ref = with_explicit_tag(image_ref)
            log_info(f"Installing '{display_ref}' as '{install_name}'...")
            workers = layer_download_workers()
            if workers != DEFAULT_LAYER_DOWNLOAD_WORKERS:
                log_info(f"Parallel download workers: {workers}")

        before_apply = None
        source_metadata = None if resolved is None else {
            "manifest": resolved[0].manifest, "image_config": resolved[0].config,
        }
        if rootfs_fd is None:
            rootfs_fd = create_install_rootfs(container_fd, rootfs_leaf, marker, incomplete=incomplete)
            if source_metadata is not None:
                _save_install_manifest(container_fd, manifest_leaf, image_ref, dist_arch, source_metadata)
        else:
            def clear_existing_rootfs() -> None:
                write_incomplete_marker(marker, dir_fd=container_fd)
                if reset_from is None and source_metadata is not None:
                    _save_install_manifest(container_fd, manifest_leaf, image_ref, dist_arch, source_metadata)
                if reset_from is None and incomplete:
                    log_info(f"Found remnants of an interrupted install of '{install_name}'. Removing and reinstalling...")
                else:
                    log_info(f"Clearing rootfs of '{install_name}'...")
                clear_incomplete_rootfs(install_name, container_fd, rootfs_fd)

            if local_path is None and url is None:
                before_apply = clear_existing_rootfs
            else:
                clear_existing_rootfs()

        if local_path is not None:
            log_info("Extracting rootfs from archive...")
            metadata = install_from_local_file(local_path, rootfs_fd, dist_arch, require_platform=require_platform)
        elif url is not None:
            with contextlib.ExitStack() as pins:
                cache_fd = open_cache_directory(BASE_CACHE_DIR, BASE_CACHE_DIR, create=True)
                pins.callback(os.close, cache_fd)
                scratch = fd_path(cache_fd)
                archive = pins.enter_context(tempfile.TemporaryFile(dir=scratch))
                log_info("Downloading archive...")
                download_file(url, archive, insecure=insecure, scratch_dir=scratch)
                log_info("Extracting rootfs from archive...")
                metadata = install_from_archive(archive, rootfs_fd, dist_arch, require_platform=require_platform)
        else:
            metadata = pull_image(
                image_ref, rootfs_fd, platform_from_arch(dist_arch), insecure=insecure, before_apply=before_apply,
                resolved=resolved,
            )

        if metadata is not None:
            saved_ref = metadata.get("image_ref") or ""
            if local_path is not None or url is not None:
                try:
                    parse_tag_reference(saved_ref)
                except InvalidReferenceError:
                    saved_ref = ""
            else:
                saved_ref = saved_ref or image_ref
            try:
                _save_install_manifest(container_fd, manifest_leaf, saved_ref, dist_arch, metadata)
            except ValueError as exc:
                raise RuntimeError(f"Invalid image metadata: {exc}") from exc

        try:
            etc_fd = dirfd.opendir_at(rootfs_fd, "etc")
        except OSError:
            etc_fd = None
        if etc_fd is not None:
            os.close(etc_fd)
            log_info("Updating '/etc/resolv.conf'...")
            write_resolv_conf(rootfs_dir, root_fd=rootfs_fd)

            log_info("Updating '/etc/hosts'...")
            write_hosts(rootfs_dir, root_fd=rootfs_fd)

        if IS_TERMUX:
            log_info("Registering Android-specific UIDs and GIDs...")
            register_android_ids(rootfs_dir, root_fd=rootfs_fd)
            configure_android_rootfs(rootfs_dir, root_fd=rootfs_fd)

        finish_install(install_name, container_fd, rootfs_fd, marker)
    except KeyboardInterrupt:
        clear_bar()
        log_error("Aborted by user.")
        interrupted = True
    except (EOFError, OSError, tarfile.TarError, RuntimeError, ChrootDistroError) as exc:
        clear_bar()
        log_error(f"Failed to install: {exc}")
        sys.exit(1)
    else:
        log_info("Finished installation.")
        if not quiet:
            msg()
            _print_start_hints(install_name, container_fd, rootfs_fd)
            msg()
    finally:
        if rootfs_fd is not None:
            os.close(rootfs_fd)
        if container_fd is not None:
            os.close(container_fd)

    if interrupted:
        for stream in (sys.stdout, sys.stderr):
            if stream is not None:
                with contextlib.suppress(OSError, ValueError):
                    stream.flush()
        os._exit(1)
