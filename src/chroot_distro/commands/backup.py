# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Archive an idle container for restore using pinned source directories.

The archive holds an optional regular manifest and the rootfs tree. Files and
links retain numeric ownership, while device nodes, FIFOs and sockets are
skipped. An exclusive container lock excludes new sessions during the walk.

File output is staged beside the destination and published without replacing
an existing entry. Stdout receives a tar stream and must flush before success.
"""

import contextlib
import errno
import io
import os
import stat
import sys
from collections.abc import Callable
from typing import IO, TextIO

if sys.version_info >= (3, 14):
    import tarfile
else:
    from backports.zstd import tarfile

import chroot_distro.helpers.mount_manager as mount_manager
import chroot_distro.helpers.session as session
from chroot_distro import dirfd
from chroot_distro.atomic import atomic_write
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.helpers import tar_write
from chroot_distro.locking import ContainerLock
from chroot_distro.message import (
    StdoutError,
    crit_error,
    escape_controls,
    log_error,
    log_info,
    quote_path,
    stdout_output,
)
from chroot_distro.names import require_valid_name
from chroot_distro.ownership import read_owner_map
from chroot_distro.paths import container_incomplete_marker, container_manifest, container_rootfs, open_container_dir
from chroot_distro.progress import (
    REDRAW_THRESHOLD_BYTES,
    clear_bar,
    draw_bytes_bar,
)

_COMPRESS_EXTS = (
    (".tar.gz", "gz"),
    (".tgz", "gz"),
    (".tar.bz2", "bz2"),
    (".tbz2", "bz2"),
    (".tar.xz", "xz"),
    (".txz", "xz"),
    (".tar.lzma", "xz"),
    (".tlzma", "xz"),
    (".tar.zst", "zst"),
    (".tzst", "zst"),
    (".tar", ""),
)

_UNSUPPORTED_EXTS = (".tar.lz4", ".tar.lz")

_COMPRESSION_ARG_MAP = {
    "gzip": "gz",
    "bzip2": "bz2",
    "xz": "xz",
    "none": "",
}


def _compression_mode(filename: str) -> str:
    """Return the tarfile compression suffix for *filename*'s extension."""
    low = filename.lower()
    for ext, comp in _COMPRESS_EXTS:
        if low.endswith(ext):
            return comp
    for ext in _UNSUPPORTED_EXTS:
        if low.endswith(ext):
            raise ValueError(f"Compression format '{ext}' is not supported.")
    return ""


class _ArchiveStdout:
    """Write complete blocks for tar and mark broken pipes at the sink."""

    def __init__(self, stream: TextIO) -> None:
        self._stream = stream
        self._buffer = stream.buffer
        self._broken = False

    def write(self, data: bytes) -> int:
        # Tar can try to write the same block again when closing after an error.
        if self._broken:
            raise StdoutError(self._stream)
        remaining = memoryview(data)
        try:
            while remaining:
                written = self._buffer.write(remaining)
                if not written:
                    raise OSError("stdout write made no progress")
                remaining = remaining[written:]
        except BrokenPipeError as exc:
            self._broken = True
            raise StdoutError(self._stream) from exc
        return len(data)


def command_backup(args) -> None:
    """Archive an installed container to a tar file or stdout."""
    name = args.container_name
    output_path = getattr(args, "output", None)
    compression_arg = getattr(args, "compression", None)
    verbose = getattr(args, "verbose", False)
    require_valid_name(name)

    if output_path == "":
        crit_error("output file path cannot be empty.")
        sys.exit(1)

    stdout = None
    compression = ""
    if compression_arg is not None:
        compression = _COMPRESSION_ARG_MAP[compression_arg]
    elif output_path:
        try:
            compression = _compression_mode(output_path)
        except ValueError as exc:
            crit_error(str(exc).lower())
            sys.exit(1)
    if output_path is None:
        with stdout_output() as stdout:
            if stdout.isatty():
                crit_error("archive data cannot be printed to console. Please specify --output.")
                sys.exit(1)

    with ContainerLock(name, exclusive=True, command="backup"):
        try:
            with contextlib.ExitStack() as pins:
                container_fd, rootfs_fd = _open_source(name, pins)
                active_pids = session.get_active_chroot_pids(name)
                if active_pids:
                    raise ChrootDistroError(f"container '{name}' has active sessions (PIDs: {active_pids}).")
                if session.has_active_session(name):
                    raise ChrootDistroError(f"container '{name}' has an active session.")
                check_mount = mount_manager.rootfs_mount_check(rootfs_fd)
                _run_backup(name, container_fd, rootfs_fd, check_mount, output_path, compression, verbose, stdout)
        except KeyboardInterrupt:
            log_error("Aborted by user.")
            sys.exit(1)
        except (ChrootDistroError, OSError, tarfile.TarError) as exc:
            log_error(f"Failed to create backup archive: {escape_controls(str(exc))}")
            sys.exit(1)
        finally:
            clear_bar()

    log_info("Finished backing up.")


def _open_source(name: str, pins: contextlib.ExitStack) -> tuple[int, int]:
    try:
        container_fd = open_container_dir(name)
        pins.callback(os.close, container_fd)
        if not dirfd.exists_at(container_fd, os.path.basename(container_incomplete_marker(name))):
            rootfs_fd = dirfd.opendir_at(container_fd, os.path.basename(container_rootfs(name)))
            pins.callback(os.close, rootfs_fd)
            return container_fd, rootfs_fd
    except FileNotFoundError:
        pass
    raise ChrootDistroError(f"container '{name}' is not installed.")


def _check_output_parent(parent_fd: int, source: os.stat_result) -> None:
    current = os.dup(parent_fd)
    try:
        while True:
            st = os.fstat(current)
            if os.path.samestat(st, source):
                raise OSError(errno.EINVAL, "backup output must be outside the source container")
            above = dirfd.opendir_at(current, "..")
            os.close(current)
            current = above
            if os.path.samestat(st, os.fstat(current)):
                return
    finally:
        os.close(current)


def _run_backup(
    name: str,
    container_fd: int,
    rootfs_fd: int,
    check_mount: Callable[[int], None],
    output_path: str | None,
    compression: str,
    verbose: bool,
    stdout: TextIO | None,
) -> None:
    source = os.fstat(container_fd)
    done_size = 0
    last_shown = 0

    def on_read(size: int) -> None:
        nonlocal done_size, last_shown
        done_size += size
        if done_size - last_shown >= REDRAW_THRESHOLD_BYTES:
            draw_bytes_bar(done_size, noun="archived")
            last_shown = done_size

    def on_entry(arcname: str) -> None:
        if verbose:
            log_info(f"Adding: '{quote_path(arcname)}'")

    def write_archive(target: IO[bytes] | _ArchiveStdout, mode: str, output: os.stat_result | None) -> None:
        with tarfile.open(fileobj=target, mode=mode) as tf:  # type: ignore[call-overload]
            manifest = os.path.basename(container_manifest(name))
            try:
                fd = dirfd.open_entry_at(container_fd, manifest)
            except FileNotFoundError:
                pass
            else:
                try:
                    st = os.fstat(fd)
                    if stat.S_ISREG(st.st_mode):
                        check_mount(fd)
                        arcname = f"{name}/manifest.json"
                        tar_write.add_entry(tf, fd, st, arcname, on_read=on_read, output=output)
                        if dirfd.source_version(st) != dirfd.source_version(dirfd.lstat_at(container_fd, manifest)):
                            raise OSError(errno.ESTALE, "archive manifest changed", arcname)
                        on_entry(arcname)
                finally:
                    os.close(fd)

            tar_write.write_tree(
                tf, rootfs_fd, f"{name}/rootfs", on_read=on_read, on_entry=on_entry,
                output=output, check_mount=check_mount, owner_map=read_owner_map(rootfs_fd),
            )
            mount_manager.refuse_rootfs_mounts(rootfs_fd)
            current = open_container_dir(name)
            try:
                rootfs = os.path.basename(container_rootfs(name))
                if (
                    dirfd.source_version(source) != dirfd.source_version(os.fstat(current))
                    or not os.path.samestat(dirfd.lstat_at(current, rootfs), os.fstat(rootfs_fd))
                ):
                    raise OSError(errno.ESTALE, "container storage changed during backup", name)
            finally:
                os.close(current)

    log_info(f"Backing up '{name}'...")
    if output_path is not None:
        log_info(f"Will write backup data to '{quote_path(output_path)}'.")
        parent, leaf = os.path.split(output_path)
        if not leaf or leaf in (".", ".."):
            raise IsADirectoryError(errno.EISDIR, "backup output must be a file", output_path)
        parent_fd = dirfd.opendir(parent or ".")
        try:
            if dirfd.exists_at(parent_fd, leaf):
                raise FileExistsError(errno.EEXIST, "backup output already exists", output_path)
            _check_output_parent(parent_fd, source)
            with atomic_write(leaf, binary_mode=True, mode=0o644, dir_fd=parent_fd, replace=False) as target:
                write_archive(target, f"w:{compression}", os.fstat(target.fileno()))
                _check_output_parent(parent_fd, source)
        finally:
            os.close(parent_fd)
    else:
        assert stdout is not None
        log_info("Will write backup data to stdout.")
        output = None
        with contextlib.suppress(io.UnsupportedOperation):
            st = os.fstat(stdout.buffer.fileno())
            if stat.S_ISREG(st.st_mode):
                output = st
        write_archive(_ArchiveStdout(stdout), f"w|{compression}", output)
        with stdout_output() as stream:
            stream.flush()
    draw_bytes_bar(done_size, noun="archived")
