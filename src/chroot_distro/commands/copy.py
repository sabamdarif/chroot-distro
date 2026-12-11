# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Copy and move files between pinned host and container endpoints.

Recursive copy merges directory trees. It preserves symlink targets and
creates independent copies of hardlinks. Special entries are reported and
left out. A move uses rename when possible and stages a complete copy before
replacing the destination across filesystems. Source removal requires a
matching inventory and stays on its original mount.
"""

import contextlib
import errno
import os
import stat
import sys
from contextlib import ExitStack

from chroot_distro import dirfd
from chroot_distro.helpers.owner import resolve_owner
from chroot_distro.helpers.shifted_rootfs import transfer_attributes
from chroot_distro.helpers.transfer import discard_moved_source
from chroot_distro.message import crit_error, log_error, log_info, quote_path, warn
from chroot_distro.ownership import transfer_owner
from chroot_distro.paths import (
    PinnedPath,
    container_locks_for_spec_pair,
    pin_path,
    refuse_pinned_overlap,
    refuse_src_dest_overlap,
    resolve_container_child,
    resolve_container_path,
    resolved_path_is_dir,
)
from chroot_distro.progress import clear_bar, draw_count_bar, progress_active


def command_copy(args) -> None:
    """Copy or move files between host paths and container paths."""
    src = args.source
    dest = args.destination
    verbose = getattr(args, "verbose", False)
    move_mode = getattr(args, "move", False)
    recursive = getattr(args, "recursive", False)
    chown = getattr(args, "chown", None)

    with ExitStack() as stack:
        for lock in container_locks_for_spec_pair(src, dest, command="copy", move=move_mode):
            stack.enter_context(lock)
        _do_copy(src, dest, verbose, move_mode, recursive, chown)


def _copy_tree_pinned(
    src_pin: PinnedPath,
    dest_pin: PinnedPath,
    verbose: bool,
    dest_display: str,
    *,
    merge: bool = False,
    owner: tuple[int, int] | None = None,
    inventory: dict[str, os.stat_result] | None = None,
) -> tuple[int, int]:
    """Copy a directory tree and report the failed and skipped entries."""
    failures = [0]
    skipped = [0]
    src_fd = dirfd.reopen(src_pin.dir_fd, src_pin.leaf)
    try:
        src_st = os.fstat(src_fd)
        try:
            os.mkdir(dest_pin.leaf, 0o700, dir_fd=dest_pin.dir_fd)
        except FileExistsError:
            if not merge:
                raise OSError(errno.EEXIST, os.strerror(errno.EEXIST), dest_display) from None
        except OSError as exc:
            raise OSError(exc.errno, exc.strerror, dest_display) from None
        try:
            dst_fd = dirfd.opendir_at(dest_pin.dir_fd, dest_pin.leaf)
        except OSError as exc:
            raise OSError(exc.errno, exc.strerror, dest_display) from None
        try:
            dirfd.make_writable(dst_fd)

            def shown(rel: str) -> str:
                return quote_path(os.path.join(dest_display, rel))

            def src_shown(rel: str) -> str:
                return quote_path(os.path.join(str(src_pin), rel) if rel else str(src_pin))

            total = 0 if verbose or not progress_active() else dirfd.count_tree_at(src_fd)
            done = [0]

            def on_entry(rel: str) -> None:
                done[0] += 1
                if verbose:
                    log_info(f"Copying: '{shown(rel)}'")
                elif total:
                    draw_count_bar(done[0], total, unit="entries")

            def on_skip(rel: str) -> None:
                done[0] += 1
                skipped[0] += 1
                warn(f"skipping special file '{shown(rel)}'.")

            def on_error(rel: str, exc: OSError) -> None:
                failures[0] += 1
                done[0] += 1
                warn(f"cannot copy '{src_shown(rel)}': {quote_path(exc.strerror or str(exc))}.")

            def owner_for(info: os.stat_result) -> tuple[int, int] | None:
                return owner if owner is not None else transfer_owner(info, src_pin.owner_map, dest_pin.owner_map)

            attributes = transfer_attributes(src_pin.owner_map, dest_pin.owner_map)

            dirfd.copy_tree_at(
                src_fd,
                dst_fd,
                merge=merge,
                owner=owner,
                owner_for=owner_for if src_pin.owner_map != dest_pin.owner_map else None,
                attributes=attributes,
                inventory=inventory,
                on_entry=on_entry,
                on_skip=on_skip,
                on_error=on_error,
            )
            dirfd.copy_metadata(src_fd, dst_fd, src_st, owner=owner_for(src_st), strict=True, attributes=attributes)
        finally:
            clear_bar()
            os.close(dst_fd)
    finally:
        os.close(src_fd)
    return failures[0], skipped[0]


def _apply_owner_after_rename(dest_pin: PinnedPath, owner: tuple[int, int], source: os.stat_result) -> int:
    """Set ownership on the verified renamed entries and report refusals."""
    refused: list[OSError] = []
    dirfd.chown_tree_at(
        dest_pin.dir_fd,
        dest_pin.leaf,
        owner,
        expected_root=source,
        on_error=lambda _rel, exc: refused.append(exc),
    )
    if refused:
        plural = "entry" if len(refused) == 1 else "entries"
        warn(
            f"moved, but {len(refused)} {plural} under '{quote_path(str(dest_pin))}' "
            f"would not take the requested owner ({quote_path(refused[0].strerror or str(refused[0]))})."
        )
    return len(refused)


def _move_across_devices(
    src: PinnedPath, dest: PinnedPath, source: os.stat_result, verbose: bool, owner: tuple[int, int] | None
) -> int:
    inventory: dict[str, os.stat_result] = {}
    with dirfd.scratch_dir_at(dest.dir_fd) as (_temporary, fd):
        stage = PinnedPath(str(dest), fd, "transfer", dest.owner_map)
        try:
            if stat.S_ISDIR(source.st_mode):
                failures, skipped = _copy_tree_pinned(src, stage, verbose, str(dest), owner=owner, inventory=inventory)
                if failures or skipped:
                    log_error("Source left in place because the copy did not complete.")
                    return failures + skipped
            elif stat.S_ISLNK(source.st_mode):
                inventory[""] = dirfd.copy_symlink_at(
                    src.dir_fd, src.leaf, fd, stage.leaf, source,
                    owner=owner if owner is not None else transfer_owner(source, src.owner_map, dest.owner_map), stable=True,
                )
            else:
                inventory[""] = dirfd.copy_file_at(
                    src.dir_fd, src.leaf, fd, stage.leaf,
                    owner=owner if owner is not None else transfer_owner(source, src.owner_map, dest.owner_map),
                    stable=True, strict=True, attributes=transfer_attributes(src.owner_map, dest.owner_map),
                )
            if dirfd.source_version(inventory[""]) != dirfd.source_version(source):
                raise OSError(errno.ESTALE, "source changed during cross-device move", src.leaf)
            dirfd.publish_entry_at(fd, stage.leaf, dest.dir_fd, dest.leaf, stage.stat())
        finally:
            with contextlib.suppress(OSError):
                dirfd.rmtree_at(fd, stage.leaf, force=True, same_mount=True)

    discard_moved_source(src, inventory)
    return 0


def _move_pinned(
    src_pin: PinnedPath,
    dest_pin: PinnedPath,
    verbose: bool = False,
    owner: tuple[int, int] | None = None,
) -> int:
    """Rename on the same mount or publish a complete copy before source removal."""
    if not src_pin.leaf:
        raise OSError(errno.EINVAL, "cannot move the root of the selected filesystem")
    pin = dirfd.open_entry_at(src_pin.dir_fd, src_pin.leaf, same_mount=True)
    try:
        source = os.fstat(pin)
        if not (stat.S_ISREG(source.st_mode) or stat.S_ISDIR(source.st_mode) or stat.S_ISLNK(source.st_mode)):
            raise OSError(errno.EINVAL, "source is not a regular file, directory or symlink", src_pin.leaf)
        if src_pin.owner_map != dest_pin.owner_map:
            return _move_across_devices(src_pin, dest_pin, source, verbose, owner)
        try:
            os.rename(src_pin.leaf, dest_pin.leaf, src_dir_fd=src_pin.dir_fd, dst_dir_fd=dest_pin.dir_fd)
        except OSError as exc:
            if exc.errno != errno.EXDEV:
                raise
        else:
            if not os.path.samestat(source, dest_pin.stat()):
                raise OSError(errno.ESTALE, "source changed during rename", src_pin.leaf)
            return _apply_owner_after_rename(dest_pin, owner, source) if owner is not None else 0
        return _move_across_devices(src_pin, dest_pin, source, verbose, owner)
    finally:
        os.close(pin)


def _do_copy(src: str, dest: str, verbose: bool, move_mode: bool, recursive: bool, chown: str | None = None) -> None:
    """Resolve endpoints, then inspect and use them through their pins."""
    src_path = resolve_container_path(src, deref_leaf=not move_mode)
    dest_path = resolve_container_path(dest, deref_leaf=not move_mode)
    owner = resolve_owner(chown, dest) if chown else None

    failures = 0
    try:
        with ExitStack() as pins:
            src_pin = pins.enter_context(pin_path(src, src_path))
            try:
                src_mode = src_pin.stat().st_mode
            except FileNotFoundError:
                crit_error(f"cannot copy '{quote_path(src)}' because the path does not exist.")
                sys.exit(1)
            link = stat.S_ISLNK(src_mode) and move_mode
            src_is_dir = stat.S_ISDIR(src_mode)
            if not (stat.S_ISREG(src_mode) or src_is_dir or link):
                crit_error(f"cannot copy '{quote_path(src)}': not a regular file or directory.")
                sys.exit(1)
            if not link and not dirfd.access_at(src_pin.dir_fd, src_pin.leaf or os.curdir, os.R_OK):
                crit_error(f"source path '{quote_path(src_path)}' is not readable.")
                sys.exit(1)
            if src_is_dir and not recursive and not move_mode:
                crit_error("source path is a directory. Use option '--recursive' to copy directories.")
                sys.exit(1)

            dest_target = resolve_container_path(dest) if move_mode else dest_path
            if resolved_path_is_dir(dest, dest_target):
                dest_path = resolve_container_child(dest, dest_target, os.path.basename(src_path), deref_leaf=not move_mode)
            refuse_src_dest_overlap(src, src_path, dest, dest_path, deref_leaf=not move_mode)
            dest_pin = pins.enter_context(pin_path(dest, dest_path, create=True))
            refuse_pinned_overlap(src_pin, dest_pin)
            if owner is not None and dest_pin.owner_map is not None:
                owner = dest_pin.owner_map.to_host(*owner)
                if owner[0] == -1 and (not move_mode or src_pin.owner_map != dest_pin.owner_map):
                    owner = (dest_pin.owner_map.uid, owner[1])

            log_info(f"Source: '{quote_path(src_path)}'")
            log_info(f"Destination: '{quote_path(dest_path)}'")
            if move_mode:
                log_info("Moving files...")
                if verbose:
                    log_info(f"Moving: '{quote_path(src_path)}' -> '{quote_path(dest_path)}'")
                failures = _move_pinned(src_pin, dest_pin, verbose, owner)
            elif src_is_dir:
                log_info("Copying files, this may take a while...")
                failures, _ = _copy_tree_pinned(src_pin, dest_pin, verbose, dest_path, merge=True, owner=owner)
            else:
                log_info("Copying files, this may take a while...")
                if verbose:
                    log_info(f"Copying: '{quote_path(src_path)}' -> '{quote_path(dest_path)}'")
                dirfd.copy_file_at(
                    src_pin.dir_fd, src_pin.leaf, dest_pin.dir_fd, dest_pin.leaf, replace=True,
                    owner=owner if owner is not None else transfer_owner(src_pin.stat(), src_pin.owner_map, dest_pin.owner_map),
                    strict=True, attributes=transfer_attributes(src_pin.owner_map, dest_pin.owner_map),
                )
    except KeyboardInterrupt:
        clear_bar()
        log_error("Aborted by user.")
        sys.exit(1)
    except OSError as exc:
        clear_bar()
        crit_error(quote_path(str(exc)))
        sys.exit(1)

    if failures:
        plural = "entry" if failures == 1 else "entries"
        if move_mode:
            crit_error(f"The move did not complete for {failures} {plural}.")
        else:
            crit_error(f"{failures} {plural} could not be copied.")
        sys.exit(1)

    log_info("Finished copying files.")
