# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""A portable copy of the build-step cache: write one directory, read one back.

`export_cache` puts what a build's RUN steps produced into a directory the user
named, and `import_cache` reads such a directory back into this machine's cache.
The layout is this program's own:

    <dir>/build-cache.json    {"version": 1, "entries": {...}}, the index's shape
    <dir>/blobs/<digest>      one layer blob, under the layer cache's own filename

`build-cache.json` rather than `index.json` because an OCI image layout claims
that name, and a `--cache-to` aimed at a directory holding one must not overwrite
it. The records are `build_cache`'s own verbatim, so neither direction translates
anything. BuildKit's cache format was never a candidate: it addresses solver
vertices this program has none of, so nothing on either side could read it.

An export carries the steps that build dispatched and no others. The whole index
would be less code, and would put the layers of a build with nothing to do with
this one into an artifact the user is about to publish. It merges into whatever
the directory already holds, so a shared directory accumulates across builds and
nothing evicts, which is the growth the local index has too.

Import is the trust boundary. The directory is the user's to name, but its
contents are nobody's to vouch for, so a blob is read once and hashed twice,
against the digest that names it and the diff_id its entry claims, before it is
published into the layer cache. That is what keeps the invariant `layers.py`
states: the file at `layer_cache_path(digest)` is either the verified bytes for
that digest or absent. An entry that fails is skipped and its step rebuilds, so a
corrupt directory costs time rather than a build.

What no check here can answer is whether a recipe hash truly names the layer its
entry points at: a directory offering another build's layer for this build's step
would be believed. `--cache-from` trusts the directory the way buildx does, and
hashing bounds that trust to content the directory actually holds.
"""

import contextlib
import fcntl
import json
import os
import re
import shutil
import tempfile
import typing

from chroot_distro import dirfd
from chroot_distro.atomic import _open_dest_dir, atomic_write
from chroot_distro.helpers import build_cache
from chroot_distro.helpers.docker.cache import layer_cache_path, open_blob_parent, snapshot_blob

INDEX_NAME = "build-cache.json"
BLOBS_NAME = "blobs"

_SCHEMA_VERSION = 1
_READ_CHUNK = 1 << 20
_RECIPE_RE = re.compile(r"[0-9a-f]{64}")


def _snapshot(parent_fd: int, name: str, entry: dict[str, typing.Any], out: typing.BinaryIO) -> None:
    snapshot_blob(parent_fd, name, entry["layer_digest"], entry["size"], out, diff_id=entry["diff_id"])


def _verified(parent_fd: int, name: str, entry: dict[str, typing.Any]) -> bool:
    try:
        with tempfile.TemporaryFile() as blob:
            _snapshot(parent_fd, name, entry, blob)
    except (OSError, RuntimeError):
        return False
    return True


def export_cache(dest: str, recipes: typing.Iterable[str]) -> tuple[int, int]:
    """Serialize a portable cache merge and publish its verified blobs before the index."""
    os.makedirs(dest, mode=0o755, exist_ok=True)
    with contextlib.ExitStack() as stack:
        root_fd = dirfd.opendir(dest)
        stack.callback(os.close, root_fd)
        fcntl.flock(root_fd, fcntl.LOCK_EX)
        entries = _read_dir_index(root_fd, dest)
        blobs_fd = dirfd.descend_at(root_fd, (BLOBS_NAME,), create=True)
        stack.callback(os.close, blobs_fd)

        exported = 0
        total = 0
        for recipe, entry in sorted(build_cache.entries_for(recipes).items()):
            path = layer_cache_path(entry["layer_digest"])
            name = os.path.basename(path)
            with tempfile.TemporaryFile() as blob:
                try:
                    source_fd = open_blob_parent(path)
                    try:
                        _snapshot(source_fd, name, entry, blob)
                    finally:
                        os.close(source_fd)
                except (OSError, RuntimeError):
                    continue
                if not _verified(blobs_fd, name, entry):
                    with atomic_write(name, binary_mode=True, mode=0o644, dir_fd=blobs_fd) as out:
                        shutil.copyfileobj(blob, out, _READ_CHUNK)
            entries[recipe] = entry
            exported += 1
            total += entry["size"]

        with atomic_write(INDEX_NAME, mode=0o644, dir_fd=root_fd) as fh:
            json.dump({"version": _SCHEMA_VERSION, "entries": entries}, fh, indent=2, sort_keys=True)
    return exported, total


def import_cache(src: str) -> tuple[int, int]:
    """Merge verified portable recipes. Return (entries added, entries refused)."""
    try:
        root_fd = dirfd.opendir(src)
    except FileNotFoundError:
        return 0, 0
    with contextlib.ExitStack() as stack:
        stack.callback(os.close, root_fd)
        entries = _read_dir_index(root_fd, src)
        if not entries:
            return 0, 0
        try:
            blobs_fd = dirfd.opendir_at(root_fd, BLOBS_NAME)
        except OSError:
            return 0, len(entries)
        stack.callback(os.close, blobs_fd)
        accepted = {}
        refused = 0
        for recipe, entry in sorted(entries.items()):
            if _take_entry(blobs_fd, recipe, entry):
                accepted[recipe] = entry
            else:
                refused += 1
        return build_cache.merge_entries(accepted), refused


def _take_entry(blobs_fd: int, recipe: str, entry: typing.Any) -> bool:
    if not _RECIPE_RE.fullmatch(recipe) or not isinstance(entry, dict) or not build_cache.entry_is_usable(entry):
        return False
    dest = layer_cache_path(entry["layer_digest"])
    name = os.path.basename(dest)

    with contextlib.ExitStack() as stack:
        try:
            cache_fd = open_blob_parent(dest)
        except FileNotFoundError:
            cache_fd = None
        except OSError:
            return False
        if cache_fd is not None:
            stack.callback(os.close, cache_fd)
            if _verified(cache_fd, name, entry):
                return True

        try:
            blob = stack.enter_context(tempfile.TemporaryFile())
            _snapshot(blobs_fd, name, entry, blob)
            if cache_fd is None:
                cache_fd = _open_dest_dir(dest)
                if cache_fd is None:
                    cache_fd = open_blob_parent(dest)
                stack.callback(os.close, cache_fd)
            with atomic_write(
                name, binary_mode=True, mode=0o644, dir_fd=cache_fd, replacement_digest=entry["layer_digest"].lower(),
            ) as out:
                shutil.copyfileobj(blob, out, _READ_CHUNK)
        except (OSError, RuntimeError):
            return False
    return True


def _read_dir_index(dir_fd: int, path: str) -> dict[str, typing.Any]:
    """Read a capped index from the same pinned directory as its blobs."""
    name = os.path.join(path, INDEX_NAME)
    try:
        fd, _ = dirfd.open_regular_at(dir_fd, INDEX_NAME, os.O_RDONLY)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ValueError(f"'{name}' is not a readable file ({exc.strerror or exc})") from exc
    try:
        data = json.loads(build_cache._read_capped(fd))
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(f"'{name}' is not a build cache index ({exc})") from exc
    finally:
        os.close(fd)

    if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
        raise ValueError(f"'{name}' is not a build cache index")
    if type(data.get("version")) is not int or data["version"] != _SCHEMA_VERSION:
        raise ValueError(f"'{name}' records schema version {data.get('version')!r}, not {_SCHEMA_VERSION}")
    entries: dict[str, typing.Any] = data["entries"]
    return entries
