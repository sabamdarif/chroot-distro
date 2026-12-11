# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Path composition and safe resolution of `name:path` specs.

Two unrelated jobs live here. The composition half (`container_dir`,
`container_rootfs`, `container_manifest`, `container_log_path`,
`installed_containers`) is the only place that knows how a container's files are
laid out under CONTAINERS_DIR or RUNTIME_DIR: nothing else may build those paths
by hand. The resolution half is a trust boundary, and it is where the care goes.

A `name:path` spec is user input naming an entry inside a rootfs a guest can
write. `resolve_container_path` walks it with the guest's own semantics, *root*
standing in for `/`, so a symlink the guest planted resolves the way the
container sees it and cannot reach the host; `..` written in the spec is refused
outright. `refuse_src_dest_overlap` then compares the two ends of a transfer
after resolution, because a link on either side is enough to make a directory a
copy of itself. `resolve_container_child` exists so the base name `copy` and
`sync` append to a destination directory gets the same walk as one that was
typed.

Resolving says where an entry belongs; it does not make it safe to use. The path
came back with no symlink components, but a guest can swap one in before the
call that acts on it, so a caller re-walks those components with `pin_path` and
works from the `(dir_fd, leaf)` a `PinnedPath` carries. That re-walk both detects
the swap and pins the inode it validated. Handing the resolved string back to the
kernel is the bug this file exists to prevent.

Storage openers guard each component below the configured XDG data base or
Termux prefix. Legacy lock writers also guard the prefix's ancestry on
Termux. Discovery and the single-container installed check both treat any
entry at the incomplete marker as unavailable for execution.
FileNotFoundError is ordinary missing storage; other refusals become
`_unusable_storage` at the installed-state boundary.

`open_container_log` retains that runtime pin while checking the log's type,
link count and inode identity. It returns only the append descriptor.
"""

import contextlib
import errno
import json
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from chroot_distro import dirfd
from chroot_distro.constants import CONTAINERS_DIR, IS_TERMUX, RUNTIME_DIR, TERMUX_PREFIX
from chroot_distro.exceptions import (
    ChrootDistroError,
    ContainerNotFoundError,
    InvalidNameError,
)
from chroot_distro.locking import ContainerLock
from chroot_distro.message import escape_controls, quote_path, warn
from chroot_distro.names import is_valid_name, require_valid_name
from chroot_distro.ownership import DEFAULT_ROOTFS, OwnerMap, read_owner_map, rootfs_leaf


def container_dir(name: str) -> str:
    """Return the absolute path to a container's top-level directory."""
    return os.path.join(CONTAINERS_DIR, name)


def container_log_path(name: str) -> str:
    """Return the log-file path used by detached `run` sessions.

    Lives alongside the session/holder state under the runtime data dir so it
    persists for the lifetime of the container's mounts and is not part of the
    rootfs itself.
    """
    return os.path.join(container_data_dir(name), "run.log")


def container_data_dir(name: str) -> str:
    """Return the path of a container's runtime state directory."""
    return os.path.join(RUNTIME_DIR, "data", name)


def open_container_log(name: str, *, state_fd: int | None = None) -> int:
    """Open a singly linked, host-owned log under the pinned runtime directory.

    Check links before opening too: unlinking a planted hardlink after open
    can leave the host inode with one link. Refused entries are never modified.
    The caller owns the returned descriptor. Checks detect substitution, not
    links or renames made after the last check.
    """
    parent_fd = open_container_data_dir(name, create=True) if state_fd is None else os.dup(state_fd)
    fd = None
    try:
        leaf = os.path.basename(container_log_path(name))
        for attempt in range(2):
            try:
                before = dirfd.lstat_at(parent_fd, leaf)
            except FileNotFoundError:
                before = None
            if before is not None and (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1):
                raise OSError(errno.EINVAL, "run log must be a singly linked regular file", leaf)
            if before is not None and (before.st_uid != os.geteuid() or before.st_mode & 0o022):
                raise PermissionError(errno.EPERM, "run log has unsafe ownership or permissions", leaf)
            flags = os.O_WRONLY | os.O_APPEND
            if before is None:
                flags |= os.O_CREAT | os.O_EXCL
            try:
                fd, opened = dirfd.open_regular_at(parent_fd, leaf, flags, 0o600)
            except FileExistsError:
                if before is None and attempt == 0:
                    continue
                raise
            current = dirfd.lstat_at(parent_fd, leaf)
            if (
                opened.st_nlink != 1
                or opened.st_uid != os.geteuid()
                or opened.st_mode & 0o022
                or (before is not None and not os.path.samestat(before, opened))
                or not stat.S_ISREG(current.st_mode)
                or current.st_nlink != 1
                or current.st_uid != os.geteuid()
                or current.st_mode & 0o022
                or not os.path.samestat(opened, current)
            ):
                raise OSError(errno.ESTALE, "run log was replaced or linked during open", leaf)
            result, fd = fd, None
            return result
        raise FileExistsError(errno.EEXIST, "run log appeared during creation", leaf)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent_fd)


def container_rootfs(name: str, *, dir_fd: int | None = None) -> str:
    """Return the absolute path to a container's rootfs directory."""
    with contextlib.ExitStack() as stack:
        if dir_fd is None:
            try:
                dir_fd = open_container_dir(name)
            except (FileNotFoundError, NotADirectoryError):
                return os.path.join(container_dir(name), DEFAULT_ROOTFS)
            stack.callback(os.close, dir_fd)
        return os.path.join(container_dir(name), rootfs_leaf(dir_fd))


def container_manifest(name: str) -> str:
    """Return the absolute path to a container's manifest.json sentinel."""
    return os.path.join(container_dir(name), "manifest.json")


def read_container_manifest(name: str, *, dir_fd: int | None = None) -> dict[str, Any]:
    """Read one bounded JSON object from a regular installed manifest."""
    from chroot_distro.helpers.download import MAX_METADATA_BYTES

    with contextlib.ExitStack() as pins:
        if dir_fd is None:
            dir_fd = open_container_dir(name)
            pins.callback(os.close, dir_fd)
        leaf = os.path.basename(container_manifest(name))
        fd, info = dirfd.open_regular_at(dir_fd, leaf, os.O_RDONLY)
        with os.fdopen(fd, "rb") as stream:
            if info.st_size > MAX_METADATA_BYTES:
                raise ValueError("manifest exceeds 16 MiB")
            raw = stream.read(MAX_METADATA_BYTES + 1)
    if len(raw) > MAX_METADATA_BYTES:
        raise ValueError("manifest exceeds 16 MiB")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("manifest must be an object")
    return data


def container_rootfs_exec_marker(rootfs: str) -> str:
    """Return the marker that records the rootfs suid/exec self-bind."""
    return os.path.join(os.path.dirname(os.path.normpath(rootfs)), ".rootfs_exec_mount")


def container_incomplete_marker(name: str) -> str:
    """Return the marker for unfinished install, reset or removal.

    Publish this marker before writing or clearing rootfs contents. Readers
    exclude the container until publication or deletion finishes.
    """
    return os.path.join(container_dir(name), ".install-incomplete")


def is_install_incomplete(name: str) -> bool:
    """Return True if *name* is a leftover from an interrupted install."""
    try:
        fd = open_container_dir(name)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise _unusable_storage(name, exc) from None
    try:
        return _incomplete_at(fd, name)
    finally:
        os.close(fd)


def _incomplete_at(fd: int, name: str) -> bool:
    try:
        dirfd.lstat_at(fd, os.path.basename(container_incomplete_marker(name)))
    except FileNotFoundError:
        return False
    return True


def container_from_spec(spec: str) -> str | None:
    """Return the container name in a `name:path` spec, or None.

    A colon separates a container from a path only when nothing before it is a
    directory separator, which is the rule scp and rsync use: `box:/etc` names a
    container, while `/tmp/a:b` and `./a:b` are host paths that happen to have a
    colon in the name. Treating every colon as a separator left such a path
    unreachable: the whole prefix was taken for a container name and rejected as
    invalid, with no spelling that could say otherwise. A bare `a:b` is still a
    container spec, so a host file named that way in the current directory is
    addressed as `./a:b`, exactly as scp requires.
    """
    head, sep, _ = spec.partition(":")
    if not sep or "/" in head:
        return None
    return head


def _validated_spec_name(spec: str) -> str | None:
    name = container_from_spec(spec)
    if name is not None and not is_valid_name(name):
        guest_path = spec.partition(":")[2]
        raise InvalidNameError(
            f"invalid container name '{quote_path(name)}' for guest path '{quote_path(guest_path)}'."
        )
    return name


_MAX_SYMLINK_HOPS = 40


def _resolve_within_root(root: str, rel_path: str, spec: str) -> str:
    """Resolve *rel_path* under *root* the way the guest would see it.

    Path components are consumed one at a time and every symlink met on the way
    is expanded with *root* standing in for `/`: an absolute link target
    restarts the walk at *root*, a relative one continues from the directory
    holding the link, and `..` is clamped so it can never climb above *root*. The
    returned path is therefore always inside *root* and contains no symlink
    components.

    Purely lexical normalisation is not enough here. os.path.normpath collapses
    `..` without looking at the filesystem, so a symlink planted inside the
    rootfs (`escape -> /`, which is perfectly ordinary as seen from inside the
    container) would pass a startswith(rootfs) check and then be followed by the
    copy, reading from or writing to the host filesystem outside the container.

    The hop count mirrors the kernel's ELOOP limit, guarding against a link cycle
    (a -> b -> a).
    """
    resolved = root
    pending = rel_path.split("/")
    hops = 0

    while pending:
        part = pending.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            if resolved != root:
                resolved = os.path.dirname(resolved)
            continue

        candidate = os.path.join(resolved, part)
        try:
            target = os.readlink(candidate)
        except OSError:
            resolved = candidate
            continue

        hops += 1
        if hops > _MAX_SYMLINK_HOPS:
            raise ChrootDistroError(f"too many symbolic links while resolving '{spec}'.")
        if target.startswith("/"):
            resolved = root
        pending = target.split("/") + pending

    return resolved


def _host_path(path: str, deref_leaf: bool) -> str:
    """Resolve a host path's symlinks, keeping the final name when asked.

    Host paths are not walked component by component the way container ones are,
    since the host filesystem is not what the chroot walk defends against, but their
    links still decide what an operation touches, and two of those decisions have
    to come out right.

    An endpoint that *is* a link is acted on by what it points at, as cp and
    rsync both do; `sync /sdcard box:/x` is the ordinary way to ask for it on
    Termux. And every parent link has to be gone before two paths can be weighed
    for overlap: `sync <dir> <link>/inner` with `link -> <dir>` is a directory
    copied into itself, and only resolution shows it.

    With deref_leaf=False just the parents are resolved, for `copy --move`, which
    renames the final name rather than following it.
    """
    if deref_leaf:
        return os.path.realpath(path)
    parent, leaf = os.path.split(path.rstrip(os.sep) or os.sep)
    if not leaf or leaf in (os.curdir, os.pardir):
        return os.path.realpath(path)
    return os.path.join(os.path.realpath(parent or os.curdir), leaf)


def _walk_spec(rootfs: str, rel_path: str, spec: str, deref_leaf: bool) -> str:
    """Resolve *rel_path* under *rootfs*, optionally keeping the last name.

    With deref_leaf=False only the parents are walked, for an operation that acts
    on the final component itself rather than on what it names. `.` and `..` name
    no entry of their own, so there is nothing to keep and the full walk
    collapses them as usual.
    """
    if not deref_leaf:
        head, _, tail = rel_path.rstrip("/").rpartition("/")
        if tail and tail not in (os.curdir, os.pardir):
            return os.path.join(_resolve_within_root(rootfs, head, spec), tail)
    return _resolve_within_root(rootfs, rel_path, spec)


_O_DIR = (getattr(os, "O_PATH", 0) or os.O_RDONLY) | os.O_DIRECTORY


def open_containers_dir() -> int:
    """Pin the container parent; the caller closes the fd."""
    anchor = TERMUX_PREFIX if IS_TERMUX else os.path.dirname(os.path.dirname(CONTAINERS_DIR))
    return _open_storage_dir(CONTAINERS_DIR, anchor, create=False)


def open_runtime_data_dir() -> int:
    """Pin the runtime data parent; the caller closes the fd."""
    anchor = TERMUX_PREFIX if IS_TERMUX else os.path.dirname(RUNTIME_DIR)
    return _open_storage_dir(os.path.join(RUNTIME_DIR, "data"), anchor, create=False)


def open_container_dir(name: str, *, create: bool = False) -> int:
    """Pin a container below its platform anchor; the caller closes the fd.

    Aliases above the anchor are allowed. Each descendant refuses symlinks,
    and a newly created directory entry is synced before descending into it.
    """
    require_valid_name(name)
    anchor = TERMUX_PREFIX if IS_TERMUX else os.path.dirname(os.path.dirname(CONTAINERS_DIR))
    return _open_storage_dir(container_dir(name), anchor, create=create)


def open_container_data_dir(name: str, *, create: bool = False) -> int:
    """Pin a container's runtime data directory; the caller closes the fd."""
    require_valid_name(name)
    anchor = TERMUX_PREFIX if IS_TERMUX else os.path.dirname(RUNTIME_DIR)
    return _open_storage_dir(container_data_dir(name), anchor, create=create)


def open_legacy_lock_root(runtime: str, *, create: bool) -> int:
    """Reject Termux prefix symlinks before writing optional legacy locks."""
    anchor = TERMUX_PREFIX if IS_TERMUX else os.path.dirname(runtime) or os.curdir
    return _open_storage_dir(runtime, anchor, create=create, guarded_anchor=IS_TERMUX)


# Android versions that symlink /data/user/0 use /data/data as the target.
def _open_termux_lock_anchor(anchor: str) -> int:
    parts = [part for part in os.path.abspath(anchor).split(os.sep) if part]
    fd = os.open(os.sep, _O_DIR)
    try:
        for index, part in enumerate(parts):
            try:
                nxt = os.open(part, _O_DIR | os.O_NOFOLLOW, dir_fd=fd)
            except OSError as exc:
                if index != 2 or parts[:3] != ["data", "user", "0"] or not dirfd.is_refusal(exc):
                    raise
                if os.readlink(part, dir_fd=fd) != "/data/data":
                    raise exc
                os.close(fd)
                fd = -1
                return _open_termux_lock_anchor(os.path.join("/data/data", *parts[3:]))
            os.close(fd)
            fd = nxt
        return dirfd.reopen(fd)
    finally:
        if fd != -1:
            os.close(fd)


def _open_storage_dir(path: str, anchor: str, *, create: bool, guarded_anchor: bool = False) -> int:
    if guarded_anchor:
        fd = _open_termux_lock_anchor(anchor)
    else:
        if create:
            os.makedirs(anchor, exist_ok=True)
        fd = dirfd.opendir(anchor)
    try:
        parts = os.path.relpath(path, anchor).split(os.sep)
        if os.pardir in parts:
            raise ValueError("storage is outside its platform anchor")
        for part in parts:
            try:
                nxt = dirfd.opendir_at(fd, part)
            except FileNotFoundError:
                if not create:
                    raise
                with contextlib.suppress(FileExistsError):
                    os.mkdir(part, dir_fd=fd)
                os.fsync(fd)
                nxt = dirfd.opendir_at(fd, part)
            os.close(fd)
            fd = nxt
        result, fd = fd, -1
        return result
    finally:
        if fd != -1:
            os.close(fd)


def open_container_rootfs(name: str, *, create: bool = False, same_mount: bool = False) -> int:
    """Pin a rootfs, optionally requiring the container directory's mount."""
    fd = open_container_dir(name, create=create)
    try:
        return dirfd.descend_at(fd, (rootfs_leaf(fd),), create=create, same_mount=same_mount)
    finally:
        os.close(fd)


def open_guest_regular(root_fd: int, path: str, *, same_mount: bool = False) -> int:
    """Open a regular guest file under a pinned root using guest symlink rules."""
    from chroot_distro.helpers.tar_extract import safe_resolve_parts_at

    parts = safe_resolve_parts_at(root_fd, path.strip("/").split("/"))
    if not parts:
        raise OSError(errno.ENOENT, "cannot resolve guest file", path)
    parent = dirfd.descend_at(root_fd, parts[:-1], same_mount=same_mount)
    try:
        fd, _ = dirfd.open_regular_at(parent, parts[-1], os.O_RDONLY, same_mount=same_mount)
        return fd
    finally:
        os.close(parent)


def _unusable_storage(name: str, exc: OSError) -> ChrootDistroError:
    """The error for a container directory that must not be followed."""
    return ChrootDistroError(
        f"the storage of container '{name}' is not usable: "
        f"'{quote_path(container_dir(name))}' has an unusable root filesystem "
        f"({exc.strerror}). Refusing to follow it; remove or move that entry and try again."
    )


def container_is_installed(name: str) -> bool:
    """True when a guarded rootfs exists without an incomplete marker."""
    try:
        fd = open_container_dir(name)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise _unusable_storage(name, exc) from None
    try:
        return _container_state_at(fd, name) == "installed"
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise _unusable_storage(name, exc) from None
    finally:
        os.close(fd)


def _container_state_at(fd: int, name: str) -> str:
    if _incomplete_at(fd, name):
        return "incomplete"
    rootfs_fd = dirfd.opendir_at(fd, rootfs_leaf(fd))
    os.close(rootfs_fd)
    return "installed"


def resolve_container_path(spec: str, *, deref_leaf: bool = True) -> str:
    """Resolve a `name:path` or plain host path to an absolute host path.

    For a `name:path` spec the result is forced to stay inside the container's
    rootfs. An attempt to traverse out with `..` segments written in the spec
    itself is rejected; symlinks stored in the rootfs are instead resolved
    against the rootfs as if it were `/`, matching what the container sees and
    denying any escape (see _resolve_within_root).

    Pass deref_leaf=False for an operation that acts on the last component
    *itself* rather than on what it names: `copy --move`, which renames the
    entry, as mv does. Only the parents then get the chroot walk. Without it,
    moving a container symlink would resolve to the link's target and move that
    instead, leaving the link behind and dangling.

    A host path is resolved to the same depth (see _host_path), so both sides of
    a transfer name the entry that will really be touched.
    """
    name = _validated_spec_name(spec)
    if name is None:
        return _host_path(spec, deref_leaf)

    rel_path = spec.partition(":")[2]
    rootfs = os.path.normpath(container_rootfs(name))
    if not container_is_installed(name):
        raise ContainerNotFoundError(f"container '{name}' does not exist.")
    rel_path = rel_path.lstrip("/")
    lexical = os.path.normpath(os.path.join(rootfs, rel_path))
    if lexical != rootfs and not lexical.startswith(rootfs + os.sep):
        raise ChrootDistroError("destination path escapes the container directory.")
    return _walk_spec(rootfs, rel_path, spec, deref_leaf)


def _overlap_path(spec: str, path: str, deref_leaf: bool) -> str:
    """The form of *path* to weigh an overlap against.

    Two paths can only be compared as strings once both are spelled the same way,
    and the two sides arrive spelled differently. A host path is fully resolved by
    _host_path, which is where resolve_container_path() already sent it.

    A container path cannot simply be handed to realpath(): below the rootfs the
    chroot walk has already resolved every component, and re-resolving those with
    *host* semantics would undo the very thing that walk is for. But the walk
    starts at a rootfs that was only ever composed lexically, and a symlink
    *above* the rootfs (a symlinked HOME or ~/.local/share, ordinary enough)
    then left the two sides incomparable: `copy -r box:/data <the same directory
    named as a host path>` did not look like a directory copied into itself. So
    the prefix is resolved and the walked remainder, which realpath must not
    touch, joined back on.
    """
    name = container_from_spec(spec)
    if name is None:
        return _host_path(path, deref_leaf)
    rootfs = os.path.normpath(container_rootfs(name))
    if path == rootfs:
        return os.path.realpath(rootfs)
    if not path.startswith(rootfs + os.sep):
        return path
    return os.path.join(os.path.realpath(rootfs), os.path.relpath(path, rootfs))


def refuse_src_dest_overlap(
    src_spec: str,
    src_path: str,
    dest_spec: str,
    dest_path: str,
    *,
    deref_leaf: bool = True,
    pruning: bool = False,
) -> None:
    """Raise when the two ends of a transfer overlap.

    Both paths are already resolved, so this weighs what the transfer will really
    touch rather than what was typed. That matters: a symlink the guest planted in
    the rootfs (`backup -> /data`) is enough to make `copy -r box:/data
    box:/backup` a directory copied into itself, which recursed until the
    interpreter's stack gave out and left a partial tree behind. A host link does
    the same from the other side, including one standing *as* an endpoint.

    Source onto itself is refused for the reason cp refuses it too: the
    destination is opened while the source is still being read, so the file comes
    out empty. The stat follows a final symlink only when the operation itself
    would, so `copy f link` is refused and `copy --move f link` renames, matching
    cp and mv; a hardlinked pair is caught either way.

    With pruning=True (`sync --delete`) the reverse containment is refused as
    well. Entries of the destination that the source does not contain are removed,
    and a source *inside* the destination is exactly such an entry: `sync --delete
    box:/a/b box:/a` deleted box:/a/b itself.
    """
    src_cmp = _overlap_path(src_spec, src_path, deref_leaf)
    dest_cmp = _overlap_path(dest_spec, dest_path, deref_leaf)
    stat_at = os.stat if deref_leaf else os.lstat

    same = src_cmp == dest_cmp
    if not same:
        try:
            same = os.path.samestat(stat_at(src_path), stat_at(dest_path))
        except OSError:
            same = False
    if same:
        raise ChrootDistroError(f"'{src_spec}' and '{dest_spec}' are the same file.")

    if dest_cmp.startswith(src_cmp.rstrip(os.sep) + os.sep):
        raise ChrootDistroError(f"cannot copy '{src_spec}' into itself: '{dest_spec}' is inside it.")

    if pruning and src_cmp.startswith(dest_cmp.rstrip(os.sep) + os.sep):
        raise ChrootDistroError(
            f"cannot sync '{src_spec}' into '{dest_spec}' with '--delete': "
            f"the source is inside the destination and would be deleted as an orphan."
        )


def resolve_container_child(spec: str, resolved: str, child: str, *, deref_leaf: bool = True) -> str:
    """Resolve *child* under the already-resolved container path *resolved*.

    `copy` and `sync` extend a destination directory with the source's base name,
    so that `copy f box:/dir` writes to `box:/dir/f`. That appended component is
    container content like any other and has to go through the same chroot walk as
    one written in the spec: `/dir/f` may itself be a symlink, and joining it
    literally would leave an unresolved link at the leaf, which the O_NOFOLLOW open
    then refuses, failing an operation that succeeds when spelled `box:/dir/f`.

    deref_leaf carries the same meaning as in resolve_container_path, and for the
    same reason: `copy --move f box:/dir` renames onto `box:/dir/f` and must
    replace a link planted there rather than follow it.
    """
    joined = os.path.join(resolved, child)
    name = container_from_spec(spec)
    if name is None:
        return _host_path(joined, deref_leaf)
    rootfs = os.path.normpath(container_rootfs(name))
    return _walk_spec(rootfs, os.path.relpath(joined, rootfs), spec, deref_leaf)


class PinnedPath:
    """A resolved path together with an fd pinning the directory it is in.

    `str(pin)` is the real path, for messages. `pin.dir_fd` and `pin.leaf` are
    what every filesystem call should use: the fd refers to a directory *inode*
    that an O_NOFOLLOW walk has just validated, so renaming a directory cannot
    re-point it, and `leaf` is the single remaining name, which callers open with
    O_NOFOLLOW themselves (see dirfd.open_file_at). A pin taken with inside=True
    has an empty leaf and its fd refers to the path itself.

    O_PATH opens a directory without needing read permission on it, which matters
    for the execute-only directories `sync` deliberately tolerates;
    dirfd.reopen() turns such a pin into a readable fd when one is needed.
    """

    __slots__ = ("dir_fd", "leaf", "owner_map", "path")

    def __init__(self, path: str, dir_fd: int, leaf: str = "", owner_map: OwnerMap | None = None) -> None:
        self.path = path
        self.dir_fd = dir_fd
        self.leaf = leaf
        self.owner_map = owner_map

    def __str__(self) -> str:
        return self.path

    def stat(self) -> os.stat_result:
        """Stat the pinned name without following a replacement link."""
        return dirfd.lstat_at(self.dir_fd, self.leaf) if self.leaf else os.fstat(self.dir_fd)


class _RefusedError(OSError):
    """A walk component is a symlink now, and was not at resolve time."""


class _MissingPinPathError(ChrootDistroError):
    """An endpoint parent disappeared or has yet to be created."""


def resolved_path_is_dir(spec: str, path: str) -> bool:
    """Identify an existing directory through a guarded parent descriptor."""
    try:
        with pin_path(spec, path) as pin:
            return stat.S_ISDIR(pin.stat().st_mode)
    except (FileNotFoundError, _MissingPinPathError):
        return False


def _has_ancestor(fd: int, expected: os.stat_result) -> bool:
    current = os.dup(fd)
    try:
        while True:
            here = os.fstat(current)
            if os.path.samestat(here, expected):
                return True
            parent = os.open(os.pardir, _O_DIR | os.O_NOFOLLOW, dir_fd=current)
            os.close(current)
            current = parent
            if os.path.samestat(here, os.fstat(current)):
                return False
    finally:
        os.close(current)


def refuse_pinned_overlap(src: PinnedPath, dest: PinnedPath, *, pruning: bool = False) -> None:
    """Refuse overlapping pinned endpoints, including aliased ancestors."""
    source = src.stat()
    try:
        target = dest.stat()
    except FileNotFoundError:
        target = None
    if target is not None and os.path.samestat(source, target):
        raise ChrootDistroError("source and destination are the same file.")
    if stat.S_ISDIR(source.st_mode) and _has_ancestor(dest.dir_fd, source):
        raise ChrootDistroError("cannot copy a directory into itself.")
    if pruning and target is not None and _has_ancestor(src.dir_fd, target):
        raise ChrootDistroError("cannot use '--delete' when the source is inside the destination.")


def _is_link_at(fd: int, part: str) -> bool:
    """True when *part* under *fd* is a symlink right now."""
    try:
        return stat.S_ISLNK(dirfd.lstat_at(fd, part).st_mode)
    except OSError:
        return False


def _descend(fd: int, part: str, create: bool, owner_map: OwnerMap | None = None) -> int:
    """Open *part* under *fd*, close *fd*, and return the new fd.

    With create=True a missing component is made on the way down. The mkdir is
    relative to a directory fd the walk has already validated and the open that
    follows is O_NOFOLLOW, so a component created here is no more redirectable
    than one that was already present, which is the whole reason the parents are
    not made by path beforehand.

    A refusal is raised as _RefusedError only once the component has been confirmed to
    be a symlink. ENOTDIR covers two unrelated things, the O_NOFOLLOW open
    declining a link and a component that is simply not a directory
    (`copy x box:/etc/passwd/y`, a plain mistake), and reporting the second as a
    race would send the user hunting for an attack.
    """
    try:
        nxt = os.open(part, _O_DIR | os.O_NOFOLLOW, dir_fd=fd)
    except FileNotFoundError:
        if not create:
            raise
        with contextlib.suppress(FileExistsError):
            if owner_map is None:
                os.mkdir(part, 0o777, dir_fd=fd)
            else:
                from chroot_distro.syscalls.capabilities import mkdir_as

                mkdir_as(fd, part, 0o777, owner_map.uid, owner_map.gid)
        nxt = os.open(part, _O_DIR | os.O_NOFOLLOW, dir_fd=fd)
    except OSError as exc:
        if dirfd.is_refusal(exc) and _is_link_at(fd, part):
            raise _RefusedError(exc.errno, exc.strerror, part) from None
        raise
    os.close(fd)
    return nxt


@contextmanager
def pin_path(spec: str, resolved: str, *, inside: bool = False, create: bool = False) -> Iterator[PinnedPath]:
    """Yield a PinnedPath for *resolved*, the result of resolving *spec*.

    resolve_container_path() returns a path with no symlink components, but
    resolving and then using it are two steps: a process inside the container can
    swap a directory for a symlink in between, and the copy would follow it out to
    the host. Re-walking the components with O_NOFOLLOW closes that window twice
    over: it *detects* the swap (a component that is now a symlink fails, and the
    command aborts) and it *pins* what it validated, since the returned fd keeps
    naming the same directory inode no matter what happens to the name.

    By default the *parent* is pinned and the final component is carried as `leaf`,
    which is what a caller operating on the path itself needs. Pass inside=True for
    a path the caller only ever works *underneath* (sync's source and destination
    roots) to walk the final component too and pin that directory itself.
    inside=True therefore also *refuses* a root that has become a symlink, which
    the default cannot do: everything written below it would go straight through.

    Pass create=True when the caller needs the walked directories to exist. Making
    them here rather than with os.makedirs() beforehand is what keeps the guarantee
    whole: makedirs() addresses each level by path, so a component swapped for a
    symlink between the resolve and the call is followed, and directories land
    outside the container before the pin gets its chance to refuse.

    A host path (no container prefix) is not walked component by component, since
    the host filesystem is not the threat, but its parent is still opened, so callers
    get the same (dir_fd, leaf) pair either way.
    """
    name = container_from_spec(spec)
    fd = None
    owner_map = None
    try:
        try:
            if name is None:
                base = resolved if inside else (os.path.dirname(resolved) or os.sep)
                leaf = "" if inside else os.path.basename(resolved)
                if create:
                    os.makedirs(base, exist_ok=True)
                fd = os.open(base, _O_DIR)
            else:
                rootfs = os.path.normpath(container_rootfs(name))
                rel = os.path.relpath(resolved, rootfs)
                parts = [] if rel == os.curdir else rel.split(os.sep)
                leaf = "" if inside else (parts.pop() if parts else "")
                fd = open_container_rootfs(name)
                owner_map = read_owner_map(fd)
                for part in parts:
                    fd = _descend(fd, part, create, owner_map)
        except OSError as exc:
            if fd is not None:
                os.close(fd)
                fd = None
            if isinstance(exc, _RefusedError):
                raise ChrootDistroError(
                    f"path '{spec}' changed while it was being resolved ({exc.strerror}); refusing to continue."
                ) from None
            if isinstance(exc, FileNotFoundError):
                raise _MissingPinPathError(f"cannot open '{quote_path(spec)}' ({exc.strerror}).") from None
            raise ChrootDistroError(f"cannot open '{spec}': {exc.strerror}.") from None
        yield PinnedPath(resolved, fd, leaf, owner_map)
    finally:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)


def container_locks_for_spec_pair(
    src_spec: str, dst_spec: str, command: str, *, move: bool = False
) -> list[ContainerLock]:
    """Validate both specs, then return their locks in acquisition order."""
    src_name = _validated_spec_name(src_spec)
    dst_name = _validated_spec_name(dst_spec)
    modes = {name: exclusive for name, exclusive in ((src_name, move), (dst_name, True)) if name is not None}
    return [ContainerLock(name, exclusive=modes[name], command=command) for name in sorted(modes)]


def discover_containers() -> tuple[list[str], list[str]]:
    """Return sorted installed and incomplete names from the same storage walk."""
    installed: list[str] = []
    incomplete: list[str] = []
    location = quote_path(CONTAINERS_DIR)
    try:
        with contextlib.ExitStack() as pins:
            parent = open_containers_dir()
            pins.callback(os.close, parent)
            for name in dirfd.listdir_at(parent):
                if not is_valid_name(name):
                    continue
                try:
                    fd = dirfd.opendir_at(parent, name)
                    try:
                        state = _container_state_at(fd, name)
                    finally:
                        os.close(fd)
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    warn(f"Cannot inspect container '{name}': {escape_controls(str(exc))}")
                else:
                    (incomplete if state == "incomplete" else installed).append(name)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            warn(f"Permission denied: cannot read containers directory '{location}'")
        elif exc.errno != errno.ENOENT:
            warn(f"Failed to list containers directory '{location}': {escape_controls(str(exc))}")
    return installed, incomplete


def installed_containers() -> list[str]:
    """Return the names available for execution."""
    return discover_containers()[0]
