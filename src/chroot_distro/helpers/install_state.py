# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Publish install and restore state and validate optional backup metadata.

The marker is synced before rootfs writes. Reinstallation refuses live sessions
and verifies mount cleanup before clearing the pinned rootfs. Completion checks
that both directories still occupy their original names before and after syncing
marker removal. Both archive readers
limit the sidecar and keep valid metadata compatible with older backups.
"""

import errno
import json
import os
import sys
from typing import Any, NoReturn

if sys.version_info >= (3, 14):
    import tarfile
else:
    from backports.zstd import tarfile

from chroot_distro import dirfd
from chroot_distro.atomic import atomic_write
from chroot_distro.helpers.download import MAX_METADATA_BYTES
from chroot_distro.helpers.mount_manager import rootfs_mount_check
from chroot_distro.message import escape_controls, log_error, warn
from chroot_distro.paths import container_rootfs, open_container_dir


def _invalid_json_constant(value: str) -> NoReturn:
    raise ValueError(f"invalid JSON constant {value}")


def validate_image_config_maps(config: dict[str, Any]) -> None:
    for field in ("Labels", "ExposedPorts"):
        value = config.get(field)
        if value is not None and not isinstance(value, dict):
            raise ValueError(f"image_config.config.{field} must be an object or null")


def read_backup_manifest(tf: tarfile.TarFile, member: tarfile.TarInfo) -> tuple[bytes, dict[str, Any]] | None:
    """Return the bytes and parsed object for a usable regular sidecar."""
    if member.size > MAX_METADATA_BYTES:
        warn("Backup manifest exceeds 16 MiB and was skipped.")
        return None
    content = tf.extractfile(member)
    if content is None:
        raise tarfile.ReadError("manifest has no data stream")
    with content:
        payload = content.read()
    if len(payload) != member.size:
        raise tarfile.ReadError("incomplete manifest data")

    try:
        data = json.loads(payload.decode("utf-8"), parse_constant=_invalid_json_constant)
        if not isinstance(data, dict):
            raise ValueError("expected a JSON object")
        for key, field_type in (("image_ref", str), ("arch", str), ("manifest", dict), ("image_config", dict)):
            value = data.get(key)
            if value is not None and not isinstance(value, field_type):
                raise ValueError(f"invalid {key} field")
        config = (data.get("image_config") or {}).get("config")
        if config is not None and not isinstance(config, dict):
            raise ValueError("invalid image_config.config field")
        validate_image_config_maps(config or {})
    except (ValueError, RecursionError) as exc:
        warn(f"Invalid backup manifest was skipped: {escape_controls(str(exc))}")
        return None
    return payload, data


def write_incomplete_marker(marker: str, *, dir_fd: int) -> None:
    with atomic_write(marker, mode=0o644, dir_fd=dir_fd):
        pass


def create_install_rootfs(container_fd: int, rootfs: str, marker: str, *, incomplete: bool) -> int:
    """Mark the operation, then create a rootfs without adopting a competing directory."""
    marker_fd = None
    try:
        with atomic_write(marker, mode=0o644, dir_fd=container_fd, replace=incomplete) as fh:
            marker_fd = os.dup(fh.fileno())
        try:
            os.mkdir(rootfs, dir_fd=container_fd)
        except FileExistsError:
            # A later retry must not take a competing directory for our partial rootfs.
            if not incomplete and os.path.samestat(os.fstat(marker_fd), dirfd.lstat_at(container_fd, marker)):
                os.unlink(marker, dir_fd=container_fd)
                os.fsync(container_fd)
            raise
        return dirfd.opendir_at(container_fd, rootfs)
    finally:
        if marker_fd is not None:
            os.close(marker_fd)


def _check_identity(name: str, container_fd: int, rootfs_fd: int) -> None:
    current_fd = open_container_dir(name)
    try:
        current_rootfs = dirfd.opendir_at(current_fd, os.path.basename(container_rootfs(name)))
        try:
            if not (
                os.path.samestat(os.fstat(current_fd), os.fstat(container_fd))
                and os.path.samestat(os.fstat(current_rootfs), os.fstat(rootfs_fd))
            ):
                raise OSError(errno.ESTALE, "container storage was replaced")
        finally:
            os.close(current_rootfs)
    finally:
        os.close(current_fd)


def clear_incomplete_rootfs(name: str, container_fd: int, rootfs_fd: int) -> None:
    check_mount = rootfs_mount_check(rootfs_fd)
    _check_identity(name, container_fd, rootfs_fd)
    for child in dirfd.listdir_at(rootfs_fd):
        dirfd.rmtree_at(rootfs_fd, child, force=True, check_mount=check_mount)


def prepare_reinstall(name: str, container_fd: int, rootfs_fd: int | None) -> None:
    """Require an idle container and verify its pinned rootfs after cleanup."""
    from chroot_distro.helpers import mount_manager, session, session_stop

    active = session.get_active_chroot_pids(name)
    if active or session.has_active_session(name):
        raise RuntimeError(f"Cannot reinstall container '{name}': It has active sessions (PIDs: {active}).")
    rootfs = container_rootfs(name)
    if rootfs_fd is not None:
        session_stop.cleanup_idle(name, rootfs)
    mount_manager.ensure_no_mounts(rootfs)
    if rootfs_fd is not None:
        _check_identity(name, container_fd, rootfs_fd)
        mount_manager.refuse_rootfs_mounts(rootfs_fd)


def finish_install(name: str, container_fd: int, rootfs_fd: int, marker: str) -> None:
    try:
        _check_identity(name, container_fd, rootfs_fd)
        os.unlink(marker, dir_fd=container_fd)
        os.fsync(container_fd)
        _check_identity(name, container_fd, rootfs_fd)
    except BaseException:
        try:
            write_incomplete_marker(marker, dir_fd=container_fd)
        except OSError as exc:
            log_error(f"Could not restore the incomplete install marker: {escape_controls(str(exc))}")
        raise
