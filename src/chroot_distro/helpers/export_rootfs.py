# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Export one built platform as a plain rootfs: a tarball, or a directory.

This is `build --export`, distinct from `--output`, which writes the OCI image
(manifest, config, layer blobs). What lands here is the filesystem alone: the
layers read back out of the content-addressed cache and applied into a scratch
tree through the same extractor an install uses, whiteouts resolved and all, so
the export is exactly the rootfs the image describes rather than the documents
about it.

`write_rootfs_tar` streams the pinned tree through the same archive writer as
backup. The plain tar keeps numeric ownership and places entries at the
archive root. Device nodes are skipped because a session recreates /dev.

`export_local_dir` copies the same tree out to a directory the caller owns.
"""

import contextlib
import errno
import itertools
import os
import sys
import typing

if sys.version_info >= (3, 14):
    import tarfile
else:
    from backports.zstd import tarfile

from chroot_distro import dirfd
from chroot_distro.atomic import atomic_write
from chroot_distro.helpers.docker.cache import layer_cache_path
from chroot_distro.helpers.docker.layers import apply_cached_layer
from chroot_distro.helpers.tar_write import write_tree
from chroot_distro.progress import REDRAW_THRESHOLD_BYTES, clear_bar, draw_bytes_bar
from chroot_distro.syscalls._libc import rename_noreplace_at

_TAR_MODES = {
    ".tar": "w",
    ".tar.gz": "w:gz",
    ".tgz": "w:gz",
    ".tar.bz2": "w:bz2",
    ".tbz2": "w:bz2",
    ".tar.xz": "w:xz",
    ".txz": "w:xz",
    ".tar.zst": "w:zst",
    ".tar.zstd": "w:zst",
}


_export_seq = itertools.count()


def _detect_tar_mode(path: str) -> str:
    """The tarfile write mode for a path's extension, plain tar when none is known."""
    low = path.lower()
    # Order matters: try longer suffixes first.
    for ext in sorted(_TAR_MODES, key=len, reverse=True):
        if low.endswith(ext):
            return _TAR_MODES[ext]
    return "w"


def _materialize(layers: list[dict[str, typing.Any]], rootfs_fd: int) -> None:
    """Rebuild the rootfs *layers* describe under *rootfs_fd*.

    The blobs come straight out of the cache the build wrote them into, so the
    tree is exactly what the image holds; a blob missing from the cache raises
    rather than yielding a truncated rootfs.
    """
    for layer in layers:
        digest = layer["digest"]
        layer_path = layer_cache_path(digest)
        if not os.path.isfile(layer_path):
            raise RuntimeError(f"Layer blob {digest} is missing from the cache; cannot rebuild the rootfs.")
        apply_cached_layer(layer_path, digest, layer.get("size"), rootfs_fd)


@contextlib.contextmanager
def _materialized_rootfs(
    layers: list[dict[str, typing.Any]],
    scratch_path: str,
    scratch_fd: int,
    tag: str,
):
    """Yield (path, fd) of a scratch tree holding the rootfs *layers* describe.

    Made under the build's own scratch root, so teardown removes it with the
    rest; the tag only names the subdirectory, and an itertools count keeps two
    exports of one image from colliding on it. The fd is used for layer
    application and both forms of export.
    """
    name = f"export-{next(_export_seq)}-{tag.replace('/', '_')}"
    os.mkdir(name, 0o700, dir_fd=scratch_fd)
    root_fd = dirfd.opendir_at(scratch_fd, name)
    try:
        _materialize(layers, root_fd)
        yield os.path.join(scratch_path, name), root_fd
    finally:
        os.close(root_fd)


def write_rootfs_tar(
    out_path: str,
    layers: list[dict[str, typing.Any]],
    scratch_path: str,
    scratch_fd: int,
    tag: str,
) -> None:
    """Write the rootfs *layers* describe as a plain tarball at *out_path*.

    Packed into the descriptor `atomic_write` staged, for the reason
    `oci_writer.write_oci_archive` gives: the output directory is the user's,
    and a reopened temporary can be swapped before the rename publishes it.
    """
    mode = _detect_tar_mode(out_path)
    with _materialized_rootfs(layers, scratch_path, scratch_fd, tag) as (_, rootfs_fd):
        done_size = 0
        last_shown = 0

        def on_read(n: int) -> None:
            nonlocal done_size, last_shown
            done_size += n
            if done_size - last_shown >= REDRAW_THRESHOLD_BYTES:
                draw_bytes_bar(done_size, noun="archived")
                last_shown = done_size

        try:
            with (
                atomic_write(os.path.abspath(out_path), binary_mode=True, replace=False) as tmp_fh,
                tarfile.open(fileobj=tmp_fh, mode=mode) as tf,  # type: ignore[call-overload]
            ):
                write_tree(tf, rootfs_fd, "", on_read=on_read, output=os.fstat(tmp_fh.fileno()))
        finally:
            clear_bar()


def export_local_dir(
    dest_dir: str,
    layers: list[dict[str, typing.Any]],
    scratch_path: str,
    scratch_fd: int,
    tag: str,
) -> None:
    """Copy the rootfs *layers* describe into the directory *dest_dir*.

    *dest_dir* must not exist yet, the caller refuses an existing one, so the
    copy lands in a tree made here rather than merging into one the user pointed
    at.
    """
    parent, name = os.path.split(os.path.abspath(dest_dir))
    os.makedirs(parent, exist_ok=True)
    parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with (
            _materialized_rootfs(layers, scratch_path, scratch_fd, tag) as (_, rootfs_fd),
            dirfd.scratch_dir_at(parent_fd) as (temporary, dest_fd),
        ):
            original = os.fstat(dest_fd)
            try:
                source_fd = dirfd.reopen(rootfs_fd)
                try:
                    dirfd.copy_tree_at(source_fd, dest_fd)
                finally:
                    os.close(source_fd)
                os.fchmod(dest_fd, 0o755)
                os.fsync(dest_fd)
                if not dirfd._same_entry_at(parent_fd, temporary, original):
                    raise OSError(errno.ESTALE, "staged rootfs directory was replaced", dest_dir)
                rename_noreplace_at(parent_fd, temporary, parent_fd, name)
                os.fsync(parent_fd)
            finally:
                if dirfd._same_entry_at(parent_fd, temporary, original):
                    dirfd.rmtree_at(parent_fd, temporary, force=True)
    finally:
        os.close(parent_fd)
