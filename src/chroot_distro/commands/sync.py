# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Mirror a file or directory between pinned host and guest endpoints.

Files are compared by size and whole-second mtime or CRC32. Endpoint symlinks
are resolved before pinning. Links encountered within a tree are copied as
links. Regular files and symlinks can replace one another. A directory type
conflict is reported with the existing entry preserved.

Directory sync records source names, mirrors entries and optionally prunes.
Each pass uses a bounded descriptor walk. Pruning requires a complete source
scan and mirror, then a complete destination scan. Deletion stays on the
selected destination mount and verifies the recorded entries before removal.
"""

import errno
import os
import stat
import sys
import zlib
from contextlib import ExitStack
from typing import Any

from chroot_distro import dirfd
from chroot_distro.helpers.owner import resolve_owner
from chroot_distro.helpers.shifted_rootfs import transfer_attributes
from chroot_distro.message import crit_error, log_error, log_info, quote_path, warn
from chroot_distro.ownership import OwnerMap, transfer_owner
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
from chroot_distro.progress import clear_bar, draw_count_bar

_META_OK, _META_FIXED, _META_REWRITE = range(3)


class _Ctx:
    """Track mirrored names, progress and errors across the three passes."""

    def __init__(
        self,
        src_root: str,
        dest_spec: str,
        verbose: bool,
        use_checksum: bool,
        owner: tuple[int, int] | None = None,
        source_map: OwnerMap | None = None,
        destination_map: OwnerMap | None = None,
    ) -> None:
        self.src_root = src_root
        self.dest_spec = dest_spec
        self.verbose = verbose
        self.use_checksum = use_checksum
        self.owner = destination_map.to_host(*owner) if owner is not None and destination_map is not None else owner
        self.source_map = source_map
        self.destination_map = destination_map
        self.attributes = transfer_attributes(source_map, destination_map)
        self.total = 1
        self.done = 0
        self.src_rels: set[str] = set()
        self.skipped_rels: set[str] = set()
        self.failures = 0
        self.destination_root: os.stat_result | None = None
        self.source_root: os.stat_result | None = None

    def owner_for(self, info: os.stat_result) -> tuple[int, int] | None:
        return self.owner if self.owner is not None else transfer_owner(info, self.source_map, self.destination_map)

    def saw(self, rel: str) -> None:
        """Record a source entry, keeping the progress total in step.

        The total is recomputed rather than incremented because the passes
        overlap: pass 1 fills src_rels and pass 2 adds whatever appeared since, so
        a count that only ever grew would run past its own total.
        """
        self.src_rels.add(rel)
        self.total = max(len(self.src_rels), 1)

    def note_failure(self, rel: str) -> None:
        """Record an entry that was skipped, and why it matters later.

        Idempotent: both passes touch the same tree, so a persistently unreadable
        entry is met twice and counting it twice would report one bad file as two.
        """
        if rel not in self.skipped_rels:
            self.skipped_rels.add(rel)
            self.failures += 1

    def shown(self, rel: str) -> str:
        """The destination path as the user typed it, for messages."""
        return quote_path(os.path.join(self.dest_spec, rel) if rel else self.dest_spec)

    def src_shown(self, rel: str) -> str:
        """The source path, for messages about the reading side."""
        return quote_path(os.path.join(self.src_root, rel) if rel else self.src_root)

    def aliases_destination(self, st: os.stat_result, rel: str) -> bool:
        if self.destination_root is None or not os.path.samestat(st, self.destination_root):
            return False
        warn(f"source directory '{self.src_shown(rel)}' aliases the destination.")
        self.note_failure(rel)
        return True

    def progress(self) -> None:
        """Draw the count bar, unless per-entry lines are already being logged."""
        if not self.verbose:
            draw_count_bar(self.done, self.total, unit="files")


def _rel(rel: str, name: str) -> str:
    """Join a relative directory path and an entry name."""
    return f"{rel}/{name}" if rel else name


def _is_special(mode: int) -> bool:
    """True for a block or character device, a FIFO or a socket."""
    return stat.S_ISBLK(mode) or stat.S_ISCHR(mode) or stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode)


def _checksum_at(dir_fd: int, name: str) -> int:
    """CRC32 of the regular file *name* under dir_fd."""
    fd, _ = dirfd.open_regular_at(dir_fd, name, os.O_RDONLY)
    try:
        crc = 0
        with open(fd, "rb", closefd=False) as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                crc = zlib.crc32(chunk, crc)
        return crc
    finally:
        os.close(fd)


def _needs_update(
    src_fd: int,
    src_name: str,
    src_st: os.stat_result,
    dst_fd: int,
    dst_name: str,
    use_checksum: bool,
) -> bool:
    """True when the destination must be rewritten from the source.

    A type or size mismatch always updates. With `--checksum` the CRC32 digests
    are compared, otherwise the whole-second modification times, which is the
    granularity a destination filesystem storing less precision than the source
    can be held to.
    """
    try:
        dst_st = dirfd.lstat_at(dst_fd, dst_name)
    except OSError:
        return True
    if stat.S_IFMT(src_st.st_mode) != stat.S_IFMT(dst_st.st_mode):
        return True
    if src_st.st_size != dst_st.st_size:
        return True
    if use_checksum:
        try:
            return _checksum_at(src_fd, src_name) != _checksum_at(dst_fd, dst_name)
        except OSError:
            return True
    return int(src_st.st_mtime) != int(dst_st.st_mtime)


def _sync_dir(dst_fd: int, name: str, mapping: OwnerMap | None = None) -> bool:
    """Create a directory while preserving any conflicting entry."""
    try:
        dst_st = dirfd.lstat_at(dst_fd, name)
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISDIR(dst_st.st_mode):
            raise OSError(errno.ENOTDIR, "destination exists and is not a directory", name)
        return False

    try:
        os.mkdir(name, 0o700, dir_fd=dst_fd)
    except PermissionError:
        dirfd.make_writable(dst_fd)
        os.mkdir(name, 0o700, dir_fd=dst_fd)
    if mapping is not None:
        fd = dirfd.opendir_at(dst_fd, name)
        try:
            os.fchown(fd, mapping.uid, mapping.gid)
        finally:
            os.close(fd)
    return True


def _sync_symlink(
    src_fd: int,
    src_name: str,
    dst_fd: int,
    dst_name: str,
    src_st: os.stat_result | None = None,
    owner: tuple[int, int] | None = None,
    default_uid: int | None = None,
) -> bool:
    """Replace a link when its target or metadata differs."""
    if src_st is None:
        src_st = dirfd.lstat_at(src_fd, src_name)
    target = os.readlink(src_name, dir_fd=src_fd)
    try:
        dst_st = dirfd.lstat_at(dst_fd, dst_name)
    except FileNotFoundError:
        if owner is not None and owner[0] == -1 and default_uid is not None:
            owner = default_uid, owner[1]
    else:
        if stat.S_ISDIR(dst_st.st_mode):
            raise OSError(errno.EISDIR, "cannot replace directory with a symlink", dst_name)
        if owner is not None:
            owner = _wanted_ids(src_st, dst_st, owner)
        if (
            stat.S_ISLNK(dst_st.st_mode)
            and os.readlink(dst_name, dir_fd=dst_fd) == target
            and (dst_st.st_uid, dst_st.st_gid) == _wanted_ids(src_st, dst_st, owner)
            and int(dst_st.st_mtime) == int(src_st.st_mtime)
        ):
            return False

    dirfd.copy_symlink_at(
        src_fd, src_name, dst_fd, dst_name, src_st, replace=True, owner=owner, retry_permissions=True
    )
    return True


def _wanted_ids(src_st: os.stat_result, dst_st: os.stat_result, owner: tuple[int, int] | None) -> tuple[int, int]:
    """The (uid, gid) the destination entry should end up with.

    `--chown :staff` names a group and no user, which reaches here as -1 for the
    uid; the destination's own keeps its place so the comparison that decides
    whether anything needs changing is not answered by a sentinel.
    """
    if owner is None:
        return (src_st.st_uid, src_st.st_gid)
    uid, gid = owner
    return (dst_st.st_uid if uid == -1 else uid, dst_st.st_gid if gid == -1 else gid)


def _refresh_file_metadata(
    src_st: os.stat_result, dst_fd: int, dst_name: str, owner: tuple[int, int] | None = None
) -> int:
    """Bring an up-to-date file's owner, mode and times into line with the source's.

    Returns _META_OK when there was nothing to do, _META_FIXED when the entry was
    corrected in place, or _META_REWRITE to ask the caller for a full rewrite.

    _needs_update compares type, size and mtime, never permissions or ownership,
    so a `chmod +x` or a `chown` with no other change would leave the
    destination on the old mode for good, and `--checksum` would leave the times
    behind in the same way.

    With `--chown` the owner it names stands in for the source's, so a
    destination already carrying it is left alone rather than corrected back and
    forth on every run.

    Owner, mode and times are applied to a descriptor, so the entry cannot be
    swapped between the test and the change, and open_regular_at refuses anything
    but a regular file. The chown goes first for the reason dirfd.copy_metadata
    gives: it drops setuid and setgid unless the caller holds CAP_FSETID. A
    destination with no ownership to set (vfat, and so /sdcard) reports nothing
    rather than the same correction on every run.

    A destination carrying more than one link is not touched at all. This is the
    one place a transfer would otherwise write to an inode it did not create, and
    a hardlink is precisely what that rule exists for: nothing distinguishes one
    a guest made to a *host* file from an ordinary rootfs entry, so an fchmod or
    an fchown here would hand a container the mode or the ownership of any file
    the host had put within its reach. The rewrite goes through _sync_file, whose
    temp-and-rename leaves the other name pointing at the old inode.
    """
    try:
        fd, dst_st = dirfd.open_regular_at(dst_fd, dst_name, os.O_RDONLY, same_mount=True)
    except FileNotFoundError:
        return _META_REWRITE
    try:
        want = stat.S_IMODE(src_st.st_mode)
        stale = int(dst_st.st_mtime) != int(src_st.st_mtime)
        want_ids = _wanted_ids(src_st, dst_st, owner)
        misowned = (dst_st.st_uid, dst_st.st_gid) != want_ids
        if stat.S_IMODE(dst_st.st_mode) == want and not stale and not misowned:
            return _META_OK
        if dst_st.st_nlink != 1:
            return _META_REWRITE
        fixed = False
        if misowned:
            try:
                os.fchown(fd, *want_ids)
                fixed = True
            except OSError as exc:
                if not dirfd.unsupported_metadata(fd, exc):
                    raise
        if fixed or stat.S_IMODE(dst_st.st_mode) != want:
            os.fchmod(fd, want)
            fixed = True
        if stale:
            os.utime(fd, ns=(src_st.st_atime_ns, src_st.st_mtime_ns))
            fixed = True
        return _META_FIXED if fixed else _META_OK
    finally:
        os.close(fd)


def _file_outcome(
    src_fd: int, src_name: str, src_st: os.stat_result, dst_fd: int, dst_name: str, ctx: _Ctx
) -> int:
    if _needs_update(src_fd, src_name, src_st, dst_fd, dst_name, ctx.use_checksum):
        return _META_REWRITE
    return _refresh_file_metadata(src_st, dst_fd, dst_name, ctx.owner_for(src_st))


def _sync_file(
    src_fd: int,
    src_name: str,
    dst_fd: int,
    dst_name: str,
    ctx: _Ctx,
    rel: str,
) -> bool:
    """Stage and publish a regular file, reporting a per-entry failure."""
    where = ctx.shown(rel)
    try:
        try:
            dst_st = dirfd.lstat_at(dst_fd, dst_name)
        except FileNotFoundError:
            dst_st = None
        if dst_st is not None and stat.S_ISDIR(dst_st.st_mode):
            raise OSError(errno.EISDIR, "cannot replace directory with a file", dst_name)

        owner = ctx.owner_for(dirfd.lstat_at(src_fd, src_name))
        if owner is not None and owner[0] == -1:
            if dst_st is not None:
                owner = (dst_st.st_uid, owner[1])
            elif ctx.destination_map is not None:
                owner = (ctx.destination_map.uid, owner[1])
        dirfd.copy_file_at(
            src_fd, src_name, dst_fd, dst_name, replace=True, replace_other=True, owner=owner, retry_permissions=True,
            strict=True, attributes=ctx.attributes,
        )
    except OSError as exc:
        warn(f"cannot sync '{ctx.src_shown(rel)}' to '{where}': {quote_path(str(exc))}")
        ctx.note_failure(rel)
        return False
    return True


def _record_level(src_fd: int, rel: str, ctx: _Ctx) -> list[str]:
    """Record one level's names and return its subdirectories."""
    try:
        names = dirfd.listdir_at(src_fd)
    except OSError:
        ctx.note_failure(rel)
        warn(f"directory '{ctx.src_shown(rel)}' is not readable, skipping.")
        return []

    subdirs = []
    for name in names:
        child = _rel(rel, name)
        ctx.saw(child)
        try:
            st = dirfd.lstat_at(src_fd, name)
        except OSError as exc:
            warn(f"cannot stat '{ctx.src_shown(child)}': {quote_path(str(exc))}")
            ctx.note_failure(child)
            continue
        if stat.S_ISDIR(st.st_mode) and not ctx.aliases_destination(st, child):
            subdirs.append(name)
    return subdirs


def _collect_rels(src_fd: int, rel: str, ctx: _Ctx) -> None:
    """Count source entries and record failures before mirroring."""
    stack: list[list[Any]] = [[src_fd, None, rel, None, False]]
    levels = dirfd.Levels(stack)
    try:
        while stack:
            frame = stack[-1]
            fd, _, cur, pending, owned = frame
            if pending is None:
                pending = frame[3] = _record_level(fd, cur, ctx)
                pending.reverse()
            if not pending:
                try:
                    levels.pop()
                finally:
                    if owned:
                        os.close(fd)
                continue

            name = pending.pop()
            child = _rel(cur, name)
            try:
                sub = dirfd.opendir_at(fd, name)
            except OSError:
                ctx.note_failure(child)
                warn(f"directory '{ctx.src_shown(child)}' is not readable, skipping.")
                continue
            levels.push([sub, None, child, None, True])
    except BaseException:
        dirfd.close_frames(stack)
        raise


def _mirror_entries(src_fd: int, dst_fd: int, rel: str, ctx: _Ctx) -> list[str]:
    """Write the files and links at one level and queue its directories."""
    try:
        names = dirfd.listdir_at(src_fd)
    except OSError as exc:
        if rel not in ctx.skipped_rels:
            warn(f"cannot read directory '{ctx.src_shown(rel)}': {quote_path(str(exc))}")
        ctx.note_failure(rel)
        return []

    subdirs = []
    for name in names:
        child = _rel(rel, name)
        ctx.saw(child)
        try:
            src_st = dirfd.lstat_at(src_fd, name)
        except OSError as exc:
            warn(f"cannot stat '{ctx.src_shown(child)}': {quote_path(str(exc))}")
            ctx.note_failure(child)
            ctx.done += 1
            ctx.progress()
            continue

        mode = src_st.st_mode

        if _is_special(mode):
            warn(f"skipping special file '{ctx.src_shown(child)}'.")
            ctx.skipped_rels.add(child)
        elif stat.S_ISDIR(mode):
            try:
                if ctx.aliases_destination(src_st, child):
                    continue
                created = _sync_dir(dst_fd, name, ctx.destination_map)
            except OSError as exc:
                warn(f"cannot create directory '{ctx.shown(child)}': {quote_path(str(exc))}")
                ctx.note_failure(child)
            else:
                subdirs.append(name)
                if ctx.verbose and created:
                    log_info(f"({ctx.done + 1}/{ctx.total}) New directory: {ctx.shown(child)}")
        elif stat.S_ISLNK(mode):
            op = "Modified" if dirfd.exists_at(dst_fd, name) else "New"
            try:
                changed = _sync_symlink(
                    src_fd, name, dst_fd, name, src_st, ctx.owner_for(src_st),
                    default_uid=ctx.destination_map.uid if ctx.destination_map is not None else None,
                )
            except OSError as exc:
                warn(f"cannot copy symlink '{ctx.src_shown(child)}': {quote_path(str(exc))}")
                ctx.note_failure(child)
            else:
                if changed and ctx.verbose:
                    log_info(f"({ctx.done + 1}/{ctx.total}) {op} symlink: {ctx.shown(child)}")
        elif stat.S_ISREG(mode):
            try:
                outcome = _file_outcome(src_fd, name, src_st, dst_fd, name, ctx)
            except OSError as exc:
                warn(f"cannot update '{ctx.shown(child)}': {quote_path(str(exc))}")
                ctx.note_failure(child)
            else:
                if outcome == _META_REWRITE:
                    op = "Modified" if dirfd.exists_at(dst_fd, name) else "New"
                    if _sync_file(src_fd, name, dst_fd, name, ctx, child) and ctx.verbose:
                        log_info(f"({ctx.done + 1}/{ctx.total}) {op} file: {ctx.shown(child)}")
                elif outcome == _META_FIXED and ctx.verbose:
                    log_info(f"({ctx.done + 1}/{ctx.total}) Metadata: {ctx.shown(child)}")

        ctx.done += 1
        ctx.progress()

    return subdirs


def _mirror_at(src_fd: int, dst_fd: int, rel: str, ctx: _Ctx) -> None:
    """Mirror directory contents before applying their metadata."""
    stack: list[list[Any]] = [[src_fd, dst_fd, rel, None, False]]
    levels = dirfd.Levels(stack)
    try:
        while stack:
            frame = stack[-1]
            sfd, dfd, cur, pending, owned = frame
            if pending is None:
                pending = frame[3] = _mirror_entries(sfd, dfd, cur, ctx)
                pending.reverse()
            if not pending:
                try:
                    levels.pop()
                    if owned:
                        try:
                            dirfd.copy_metadata(sfd, dfd, owner=ctx.owner_for(os.fstat(sfd)), strict=True, attributes=ctx.attributes)
                        except OSError as exc:
                            warn(f"cannot update '{ctx.shown(cur)}' ({quote_path(str(exc))}).")
                            ctx.note_failure(cur)
                finally:
                    if owned:
                        os.close(dfd)
                        os.close(sfd)
                continue

            name = pending.pop()
            child = _rel(cur, name)
            try:
                sub_src = dirfd.opendir_at(sfd, name)
            except OSError as exc:
                warn(f"cannot descend into source '{ctx.src_shown(child)}' ({quote_path(str(exc))}).")
                ctx.note_failure(child)
                continue
            levels.push([sub_src, None, child, None, True])
            try:
                sub_dst = stack[-1][1] = dirfd.opendir_at(dfd, name)
                destination = os.fstat(sub_dst)
                if os.path.samestat(os.fstat(sub_src), destination) or (
                    ctx.source_root is not None and os.path.samestat(ctx.source_root, destination)
                ):
                    raise OSError(errno.EINVAL, "destination directory aliases the source", name)
            except OSError as exc:
                levels.truncate(len(stack) - 1)
                if dirfd.is_refusal(exc):
                    warn(f"'{ctx.shown(child)}' changed to a symlink during the transfer, skipping.")
                else:
                    warn(f"cannot descend into '{ctx.shown(child)}': {quote_path(str(exc))}")
                ctx.note_failure(child)
    except BaseException:
        dirfd.close_frames(stack)
        raise


def _prune_stat(dst_fd: int, name: str) -> os.stat_result:
    fd = dirfd.open_entry_at(dst_fd, name, same_mount=True)
    try:
        return os.fstat(fd)
    finally:
        os.close(fd)


def _prune_dir(dst_fd: int, name: str, expected: os.stat_result) -> int:
    fd = dirfd.open_entry_at(dst_fd, name, same_mount=True)
    try:
        if not os.path.samestat(os.fstat(fd), expected):
            raise OSError(errno.ESTALE, "directory changed during prune", name)
        return dirfd.reopen(fd)
    finally:
        os.close(fd)


def _collect_extras_at(
    dst_fd: int,
    ctx: _Ctx,
    extras: dict[str, os.stat_result],
    parents: dict[str, os.stat_result],
) -> None:
    """Record destination entries and their containing directories."""
    stack: list[list[Any]] = [[dst_fd, None, "", None, False]]
    levels = dirfd.Levels(stack)
    try:
        while stack:
            frame = stack[-1]
            fd, _, cur, pending, owned = frame
            if pending is None:
                pending = frame[3] = dirfd.listdir_at(fd)
            if not pending:
                try:
                    levels.pop()
                finally:
                    if owned:
                        os.close(fd)
                continue

            name = pending.pop()
            child = _rel(cur, name)
            st = _prune_stat(fd, name)
            if cur in extras or child not in ctx.src_rels:
                extras[child] = st
            if stat.S_ISDIR(st.st_mode):
                sub = _prune_dir(fd, name, st)
                parents[child] = st
                levels.push([sub, None, child, None, True])
    finally:
        dirfd.close_frames(stack)


def _restore_dir_metadata(fd: int, saved_st: os.stat_result | None) -> None:
    """Restore directory metadata changed by removal."""
    if saved_st is not None:
        try:
            os.fchmod(fd, stat.S_IMODE(saved_st.st_mode))
        except OSError as exc:
            if not dirfd.unsupported_metadata(fd, exc):
                raise
        try:
            os.utime(fd, ns=(saved_st.st_atime_ns, saved_st.st_mtime_ns))
        except OSError as exc:
            if not dirfd.unsupported_metadata(fd, exc):
                raise


def _remove_extras_at(
    dst_fd: int,
    extras: dict[str, os.stat_result],
    parents: dict[str, os.stat_result],
    ctx: _Ctx,
) -> None:
    """Remove the recorded extras and restore destination directory metadata."""
    stack: list[list[Any]] = [[dst_fd, None, "", "", None, None, False]]
    levels = dirfd.Levels(stack)
    deleted = 0

    def remove(parent: int, name: str, rel: str, *, directory: bool) -> None:
        nonlocal deleted
        try:
            actual = _prune_stat(parent, name)
            scanned = extras[rel]
            if not os.path.samestat(actual, scanned) or (
                not directory and (actual.st_mtime_ns, actual.st_size) != (scanned.st_mtime_ns, scanned.st_size)
            ):
                raise OSError(errno.ESTALE, "destination changed after prune scan", name)
            action = os.rmdir if directory else os.unlink
            try:
                action(name, dir_fd=parent)
            except PermissionError:
                dirfd.make_writable(parent)
                action(name, dir_fd=parent)
            deleted += 1
            if ctx.verbose:
                log_info(f"({deleted}/{len(extras)}) Delete: {ctx.shown(rel)}")
        except OSError as exc:
            warn(f"cannot prune '{ctx.shown(rel)}' ({quote_path(str(exc))}).")
            ctx.note_failure(rel)

    try:
        while stack:
            frame = stack[-1]
            fd, _, cur, leaf, pending, saved_st, owned = frame
            if pending is None:
                saved_st = frame[5] = os.fstat(fd)
                pending = frame[4] = dirfd.listdir_at(fd)
            if not pending:
                try:
                    levels.pop()
                    if cur in extras:
                        remove(stack[-1][0], leaf, cur, directory=True)
                    else:
                        _restore_dir_metadata(fd, saved_st)
                finally:
                    if owned:
                        os.close(fd)
                continue

            name = pending.pop()
            child = _rel(cur, name)
            if child in parents:
                try:
                    sub = _prune_dir(fd, name, parents[child])
                except OSError as exc:
                    warn(f"cannot scan '{ctx.shown(child)}' to prune it ({quote_path(str(exc))}).")
                    ctx.note_failure(child)
                else:
                    levels.push([sub, None, child, name, None, None, True])
            elif child in extras:
                remove(fd, name, child, directory=False)
    finally:
        dirfd.close_frames(stack)


def command_sync(args) -> None:
    """Mirror *src* to *dest*, optionally deleting orphaned entries."""
    src = args.source
    dest = args.destination
    verbose = getattr(args, "verbose", False)
    use_checksum = getattr(args, "checksum", False)
    delete = getattr(args, "delete", False)
    chown = getattr(args, "chown", None)

    with ExitStack() as stack:
        for lock in container_locks_for_spec_pair(src, dest, command="sync"):
            stack.enter_context(lock)
        _do_sync(src, dest, verbose, use_checksum, delete, chown)


def _do_sync(src: str, dest: str, verbose: bool, use_checksum: bool, delete: bool, chown: str | None = None) -> None:
    """Mirror through pinned endpoints and report incomplete work."""
    src_path = resolve_container_path(src)
    dest_path = resolve_container_path(dest)
    owner = resolve_owner(chown, dest) if chown else None

    with ExitStack() as pins:
        src_pin = pins.enter_context(pin_path(src, src_path))
        try:
            src_st = src_pin.stat()
        except FileNotFoundError:
            crit_error(f"source path '{quote_path(src)}' does not exist.")
            sys.exit(1)
        src_is_dir = stat.S_ISDIR(src_st.st_mode)
        if not (src_is_dir or stat.S_ISREG(src_st.st_mode)):
            crit_error(f"cannot sync '{quote_path(src)}' because it is not a regular file or directory.")
            sys.exit(1)
        if src_is_dir and not dirfd.access_at(src_pin.dir_fd, src_pin.leaf or os.curdir, os.R_OK | os.X_OK):
            crit_error(f"source directory '{quote_path(src)}' is not readable.")
            sys.exit(1)
        if delete and not src_is_dir:
            crit_error("option '--delete' needs a directory as the source.")
            sys.exit(1)

        if not src_is_dir and resolved_path_is_dir(dest, dest_path):
            dest_path = resolve_container_child(dest, dest_path, os.path.basename(src_path))
        refuse_src_dest_overlap(src, src_path, dest, dest_path, pruning=delete)
        dest_pin = pins.enter_context(pin_path(dest, dest_path, inside=src_is_dir, create=src_is_dir))
        refuse_pinned_overlap(src_pin, dest_pin, pruning=delete)

        log_info("Synchronizing files...")
        log_info(f"Source: '{quote_path(src_path)}'")
        log_info(f"Destination: '{quote_path(dest_path)}'")
        ctx = _Ctx(src_path, dest, verbose, use_checksum, owner, src_pin.owner_map, dest_pin.owner_map)
        try:
            if src_is_dir:
                _sync_directory(src_pin, dest_pin, ctx, delete)
            else:
                _sync_single(src_pin, dest_pin, ctx)
        except KeyboardInterrupt:
            clear_bar()
            log_error("Aborted by user.")
            sys.exit(1)
        except OSError as exc:
            clear_bar()
            crit_error(quote_path(str(exc)))
            sys.exit(1)

    clear_bar()
    if ctx.failures:
        plural = "entry" if ctx.failures == 1 else "entries"
        crit_error(f"{ctx.failures} {plural} could not be transferred.")
        sys.exit(1)
    log_info("Finished synchronizing.")


def _sync_single(src_pin: PinnedPath, dest_pin: PinnedPath, ctx: _Ctx) -> None:
    """Mirror a pinned regular file."""
    src_st = src_pin.stat()
    if not stat.S_ISREG(src_st.st_mode):
        raise OSError(errno.ESTALE, "source changed during transfer", str(src_pin))
    outcome = _file_outcome(src_pin.dir_fd, src_pin.leaf, src_st, dest_pin.dir_fd, dest_pin.leaf, ctx)
    if outcome == _META_REWRITE:
        _sync_file(src_pin.dir_fd, src_pin.leaf, dest_pin.dir_fd, dest_pin.leaf, ctx, "")


def _sync_directory(src_pin: PinnedPath, dest_pin: PinnedPath, ctx: _Ctx, delete: bool) -> None:
    """Sync a directory source: count, mirror, then optionally prune.

    The root's own metadata is applied last of all: the source mode may take the
    write bit off the directory everything above still had to write into, and both
    the mirror and the prune bump its mtime.
    """
    src_fd = dirfd.reopen(src_pin.dir_fd, src_pin.leaf)
    try:
        dst_fd = dirfd.reopen(dest_pin.dir_fd, dest_pin.leaf)
        try:
            ctx.destination_root = os.fstat(dst_fd)
            ctx.source_root = os.fstat(src_fd)
            if os.path.samestat(ctx.source_root, ctx.destination_root):
                raise OSError(errno.EINVAL, "source and destination are the same directory")
            _collect_rels(src_fd, "", ctx)
            _mirror_at(src_fd, dst_fd, "", ctx)
            clear_bar()

            dirfd.copy_metadata(src_fd, dst_fd, owner=ctx.owner_for(ctx.source_root), strict=True, attributes=ctx.attributes)
            if delete:
                _prune(dst_fd, ctx)
        finally:
            os.close(dst_fd)
    finally:
        os.close(src_fd)


def _prune(dst_fd: int, ctx: _Ctx) -> None:
    """Remove orphans only after successful source and destination scans."""
    if ctx.skipped_rels:
        warn("not deleting anything: the source could not be fully transferred.")
        return
    extras: dict[str, os.stat_result] = {}
    parents: dict[str, os.stat_result] = {}
    try:
        _collect_extras_at(dst_fd, ctx, extras, parents)
    except OSError as exc:
        warn(f"not deleting anything: cannot scan '{ctx.shown('')}': {quote_path(str(exc))}")
        ctx.note_failure("")
        return
    if extras:
        _remove_extras_at(dst_fd, extras, parents, ctx)
