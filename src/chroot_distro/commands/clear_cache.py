# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""`chroot-distro clear-cache`: empty the download cache, or drop the build cache.

The default removes the contents of the pinned cache directory without crossing
mounts and reports the blocks of successfully unlinked files. The CLI holds an
exclusive cache activity lock throughout. `--build-cache` drops the build index and the layer
blobs that nothing else names, so the downloaded base images stay where they are.
Those are the most expensive thing here to re-acquire, and on a metered connection
the wrong thing to throw away.

`--build-cache` refuses to run while any other command holds a lock: a build in
progress has recorded steps whose layers this would unpin, and it names them in the
image it stores last of all.
"""

import contextlib
import errno
import os
import stat
import sys
from collections.abc import Callable
from functools import partial

from chroot_distro import dirfd
from chroot_distro.constants import BASE_CACHE_DIR, LAYER_CACHE_DIR, PROGRAM_NAME
from chroot_distro.helpers.build_cache import discard_index, index_path, prune, referenced_layer_digests
from chroot_distro.helpers.docker import layer_cache_path, referenced_blob_digests
from chroot_distro.helpers.docker.cache import open_blob_parent, open_cache_directory, read_blob_references
from chroot_distro.locking import busy_locks
from chroot_distro.message import crit_error, log_error, log_info, quote_path
from chroot_distro.names import is_valid_name
from chroot_distro.paths import container_manifest, container_rootfs, open_containers_dir
from chroot_distro.progress import fmt_size
from chroot_distro.syscalls.mount import fd_path, read_mountinfo


def _parse_size(raw: str) -> int:
    """Parse a byte size with an optional K/M/G suffix, or refuse it."""
    text = raw.strip().upper()
    multipliers = {"K": 1024, "M": 1024 * 1024, "G": 1024 * 1024 * 1024}
    try:
        if text[-1] in multipliers:
            return max(0, int(text[:-1]) * multipliers[text[-1]])
        return max(0, int(text))
    except (ValueError, IndexError):
        crit_error(f"invalid --keep size '{raw}' (use a number, optionally with a K, M or G suffix).")
        sys.exit(1)


def _cache_mount_guard(directory: int) -> Callable[[int], None]:
    try:
        mount = dirfd._mount_id(directory)
    except OSError as exc:
        if exc.errno != errno.ENOTSUP:
            raise
        return _refuse_mountpoint

    parent = dirfd.opendir_at(directory, "..")
    try:
        if dirfd._mount_id(parent) != mount:
            raise OSError(errno.EXDEV, "cache directory is a mount point")
    finally:
        os.close(parent)

    def check(entry: int) -> None:
        if dirfd._mount_id(entry) != mount:
            raise OSError(errno.EXDEV, "entry is on another mount")

    return check


# Android 3.10 reports mount targets in mountinfo but has no fdinfo mount ID.
def _refuse_mountpoint(entry: int) -> None:
    target = os.readlink(fd_path(entry))
    if not os.path.isabs(target) or target.endswith(" (deleted)"):
        raise OSError(errno.ESTALE, "cannot identify cache entry's mount")
    mounts = read_mountinfo()
    if not mounts or any(mount.target == target for mount in mounts.values()):
        raise OSError(errno.EXDEV, "cache entry is a mount point or its mount is unavailable")


def command_clear_cache(args) -> None:
    """Empty the download cache or remove unused build data."""
    if getattr(args, "build_cache", False):
        _sweep_build_cache(args)
        return

    verbose = getattr(args, "verbose", False)
    reclaimed = 0
    failed = False

    def removed(path: str, rel: str, info: os.stat_result) -> None:
        nonlocal reclaimed
        if info.st_nlink == 1:
            reclaimed += info.st_blocks * 512
        if verbose:
            entry = os.path.join(path, rel) if rel else path
            log_info(f"Removed: '{quote_path(entry)}'")

    def failed_remove(path: str, rel: str, exc: OSError) -> None:
        nonlocal failed
        failed = True
        entry = os.path.join(path, rel) if rel else path
        log_error(f"Cannot remove '{quote_path(entry)}': {quote_path(exc.strerror or str(exc))}")

    try:
        with contextlib.ExitStack() as pins:
            try:
                directory = open_cache_directory(BASE_CACHE_DIR, BASE_CACHE_DIR)
            except FileNotFoundError:
                log_info("Cache is empty.")
                return
            pins.callback(os.close, directory)
            check_mount = _cache_mount_guard(directory)
            check_mount(directory)
            names = dirfd.listdir_at(directory)
            if not names:
                log_info("Cache is empty.")
                return

            log_info("Clearing cache...")
            for name in names:
                path = os.path.join(BASE_CACHE_DIR, name)
                dirfd.rmtree_at(
                    directory, name, force=True, check_mount=check_mount,
                    on_error=partial(failed_remove, path),
                    on_unlink=partial(removed, path),
                )
    except OSError as exc:
        failed_remove(BASE_CACHE_DIR, "", exc)

    log_info(f"Reclaimed {fmt_size(reclaimed)} of disk space from cache files.")
    if failed:
        log_error("Finished with errors. Some files were retained.")
        sys.exit(1)


def _sweep_build_cache(args) -> None:
    """Drop or prune the build index, then the layer blobs nothing references.

    Without `--keep` the whole index goes; with it, `prune()` evicts
    least-recently-used entries until the pinned layers fit under the size. The
    keep set is computed before anything is deleted, so a reference source that
    cannot be read leaves the cache exactly as it was. The index then goes first
    and a failure to remove it stops the command before a blob it still pins is
    touched: unpinned-then-kept is untidy, pinned-then-deleted is the direction
    that matters.

    Without `--keep` the index is never read, only unlinked, which is what makes
    that form work on one too corrupt to parse. What survives is what a cached
    image lists, including every layer of an image a build produced, so what
    actually goes is the build's own bookkeeping, the intermediates no image
    kept (multi-stage stages, the output of steps rebuilt since), and the
    ordinary orphans a killed download or a local OCI install left behind.
    """
    verbose = getattr(args, "verbose", False)
    keep_arg = getattr(args, "keep", None)

    busy = busy_locks()
    if busy:
        crit_error(
            f"another {PROGRAM_NAME} command is running{busy[0][1]}. A build in progress has "
            f"recorded steps whose layers this would unpin, and it names them in the image it "
            f"stores last of all; try again once it has finished."
        )
        sys.exit(1)

    keep = _referenced_blob_names()
    keep_bytes = _parse_size(keep_arg) if keep_arg is not None else 0
    if keep_bytes:
        dropped, pruned_bytes = prune(keep_bytes)
        if dropped:
            log_info(f"Pruned {dropped} cached step(s) ({fmt_size(pruned_bytes)}).")
        keep.update(os.path.basename(layer_cache_path(digest)) for digest in referenced_layer_digests())
        index_removed, reclaimed = False, 0
    else:
        index_removed, reclaimed = _drop_build_index(verbose)

    failed = False
    try:
        layer_fd = open_blob_parent(os.path.join(LAYER_CACHE_DIR, "entry"))
    except FileNotFoundError:
        if not index_removed:
            log_info("The build cache is already empty.")
        return
    except OSError as exc:
        crit_error(f"cannot read the layer cache: {quote_path(exc.strerror or str(exc))}")
        sys.exit(1)
    try:
        orphans, total = _collect_orphans(layer_fd, keep)
        if orphans:
            log_info(f"Removing {len(orphans)} unreferenced layer(s) ({fmt_size(total)})...")
        elif not index_removed and keep_arg is None:
            log_info("The build cache is already empty.")
            return

        for name, info in orphans:
            path = os.path.join(LAYER_CACHE_DIR, name)
            try:
                if not dirfd._same_entry_at(layer_fd, name, info):
                    continue
                os.unlink(name, dir_fd=layer_fd)
            except OSError as exc:
                log_error(f"Cannot remove '{quote_path(path)}': {quote_path(exc.strerror or str(exc))}")
                failed = True
                continue
            reclaimed += info.st_size
            if verbose:
                log_info(f"Removed: '{quote_path(path)}'")
    finally:
        os.close(layer_fd)

    log_info(f"Reclaimed {fmt_size(reclaimed)} of disk space.")

    if failed:
        log_error("Finished with errors. Some files probably were not deleted.")
        sys.exit(1)


def _referenced_blob_names() -> set[str]:
    """Return the layer-cache file names a cached image still names.

    Digests are mapped forward into file names, never the reverse: a name in the
    cache is garbage exactly when no live reference produces it, which collects
    a download killed mid-flight for free. A digest too malformed to map to a
    path names no file here, since every writer validates before creating one.

    The manifest cache failing to answer ends the command rather than shrinking
    the set. An unreadable reference is not an absent one, and treating it as
    one deletes the layers of an image the user still has.
    """
    digests, unreadable = referenced_blob_digests()
    try:
        digests.update(_installed_blob_digests())
    except (OSError, ValueError, RecursionError) as exc:
        crit_error(f"Cannot read installed image references. Nothing was removed. {quote_path(str(exc))}")
        sys.exit(1)
    if unreadable:
        crit_error(
            f"cached image entry '{quote_path(unreadable[0])}' cannot be read, so the layers "
            f"it holds cannot be identified. Nothing was removed."
        )
        sys.exit(1)

    names = set()
    for digest in digests:
        try:
            names.add(os.path.basename(layer_cache_path(digest)))
        except RuntimeError:
            continue
    return names


def _drop_build_index(verbose: bool) -> tuple[bool, int]:
    """Delete the build-cache index, returning (removed, bytes reclaimed).

    Failure is fatal on purpose. The caller goes on to collect the layers this
    index was pinning, which is only correct once the entries naming them are
    gone.
    """
    try:
        removed, size = discard_index()
    except OSError as exc:
        crit_error(
            f"cannot remove the build cache index '{quote_path(index_path())}': "
            f"{quote_path(exc.strerror or str(exc))}. Nothing was removed."
        )
        sys.exit(1)

    if not removed:
        return False, 0
    if verbose:
        log_info(f"Removed: '{quote_path(index_path())}'")
    log_info(f"Removed the build cache index ({fmt_size(size)}).")
    return True, size


def _installed_blob_digests() -> set[str]:
    """Keep blobs named by installed images, including local OCI installs."""
    digests: set[str] = set()
    try:
        root_fd = open_containers_dir()
    except FileNotFoundError:
        return digests
    try:
        for name in dirfd.listdir_at(root_fd):
            if not is_valid_name(name) or not stat.S_ISDIR(dirfd.lstat_at(root_fd, name).st_mode):
                continue
            fd = dirfd.opendir_at(root_fd, name)
            try:
                try:
                    rootfs = dirfd.opendir_at(fd, os.path.basename(container_rootfs(name)))
                except FileNotFoundError:
                    continue
                os.close(rootfs)
                try:
                    digests.update(read_blob_references(fd, os.path.basename(container_manifest(name)), allow_empty=True))
                except FileNotFoundError:
                    continue
            finally:
                os.close(fd)
    finally:
        os.close(root_fd)
    return digests


def _collect_orphans(layer_fd: int, keep: set[str]) -> tuple[list[tuple[str, os.stat_result]], int]:
    """Return unreferenced files and their identity under the pinned cache."""
    orphans = []
    total = 0
    for name in sorted(dirfd.listdir_at(layer_fd)):
        if name in keep:
            continue
        try:
            info = dirfd.lstat_at(layer_fd, name)
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode):
            orphans.append((name, info))
            total += info.st_size
    return orphans, total
