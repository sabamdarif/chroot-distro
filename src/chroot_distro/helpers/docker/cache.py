# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""The content-addressed blob cache and the manifest cache, addressed by name.

A digest arrives inside a registry document and then becomes a filename, so
`validate_digest` guards every path this module builds: the algorithm and hex form are
checked before `:` is rewritten to `_`, and a malformed digest raises instead of
reaching the filesystem. `layer_cache_path` is therefore the same path for the same
blob from any image, which is what lets two images share a layer.

The manifest key is a sha256 of `canonical_ref()` plus the platform, so a reference has
one spelling per platform no matter how the user typed it, and
`linux/arm/v7` is not the same entry as another `arm` variant: the key carries the whole
platform because the entry decides what a container or a build stage stands on. The key
uses the tag or digest in the reference. Re-pulling a moved tag overwrites its entry.
Pinned pulls save a parsed record so pruning can retain their layers.

`load_manifest_cache` reports any failure as a miss, because a re-fetch is always
correct, and it holds an entry to the platform it was asked for twice over: against the
platform the entry recorded, and against the one its image config declares. An entry
written before the key carried the platform is still read, under the old
architecture-only key, because a `build` that ran then left the only record of the image
it produced there and `push` has nothing else to find it by; nothing is written back
under that name.

`referenced_blob_digests` is the opposite and fails closed: it returns the
paths it could not parse alongside the digests it found, and a caller pruning the layer
cache has to stop on a non-empty *unreadable* rather than read it as an absence of
references. Only `<key>.json` entries are read, since an `atomic_write` temporary is
half a file by definition.
"""

import contextlib
import errno
import gzip
import hashlib
import json
import logging
import os
import re
import stat
import tempfile
import typing
import zlib

from chroot_distro import dirfd
from chroot_distro.arch import Platform
from chroot_distro.atomic import _open_dest_dir, _state_location, atomic_write
from chroot_distro.constants import BASE_CACHE_DIR, LAYER_CACHE_DIR, MANIFEST_CACHE_DIR, cache_anchor
from chroot_distro.helpers.docker.media import manifest_layers, normalized_variant, read_descriptor
from chroot_distro.helpers.docker.refs import canonical_ref
from chroot_distro.helpers.download import MAX_METADATA_BYTES
from chroot_distro.paths import _open_storage_dir
from chroot_distro.syscalls.mount import fd_path

log = logging.getLogger(__name__)

_MANIFEST_RECORD_LIMIT = 7 * MAX_METADATA_BYTES
_DIGEST_RE = re.compile(r"^[A-Za-z0-9]+(?:[+_.\-][A-Za-z0-9]+)*:[A-Fa-f0-9]+$")


def is_valid_digest(digest: object) -> bool:
    """Return True when *digest* is a well-formed `algorithm:hex` digest.

    The predicate every reader of a digest that arrived in someone else's
    document wants: the build cache index refuses an entry whose layer digest is
    not one, rather than letting it reach a filename.
    """
    return isinstance(digest, str) and bool(_DIGEST_RE.fullmatch(digest))


def validate_digest(digest: str) -> str:
    """Return *digest* unchanged when well-formed; raise otherwise."""
    if not is_valid_digest(digest):
        raise RuntimeError(f"Malformed digest: {digest!r}")
    return digest


def layer_cache_path(digest: str) -> str:
    """Return the on-disk path of the cached blob for *digest*."""
    validate_digest(digest)
    return os.path.join(LAYER_CACHE_DIR, digest.replace(":", "_"))


def open_cache_directory(path: str, cache_dir: str, *, create: bool = False) -> int:
    """Pin cache components below the configured platform anchor."""
    anchor = cache_anchor(cache_dir)
    real_anchor = os.path.realpath(anchor)
    return _open_storage_dir(os.path.join(real_anchor, os.path.relpath(path, anchor)), real_anchor, create=create)


def open_blob_parent(path: str, *, create: bool = False) -> int:
    """Open the cache blob's parent without following fixed state-directory names."""
    if path.startswith(BASE_CACHE_DIR.rstrip(os.sep) + os.sep):
        return open_cache_directory(os.path.dirname(path), BASE_CACHE_DIR, create=create)
    if create:
        opened = _open_dest_dir(path)
        if opened is not None:
            return opened
    root, parts = _state_location(path)
    if root is None:
        return dirfd.opendir(os.path.dirname(path) or ".")
    fd = dirfd.opendir(root)
    try:
        return dirfd.descend_at(fd, parts[:-1])
    finally:
        os.close(fd)


def has_blob_file(path: str) -> bool:
    """Check for a candidate without reading it or following cache symlinks."""
    try:
        parent = open_blob_parent(path)
        try:
            return stat.S_ISREG(dirfd.lstat_at(parent, os.path.basename(path)).st_mode)
        finally:
            os.close(parent)
    except OSError:
        return False


class CachedBlobError(RuntimeError):
    """A cached blob is missing or cannot be verified."""


def snapshot_blob(
    parent_fd: int,
    name: str,
    digest: str,
    size: int | None,
    out: typing.BinaryIO | None,
    *,
    diff_id: str | None = None,
) -> None:
    """Copy and verify the same private bytes a caller will consume."""
    try:
        fd, info = dirfd.open_regular_at(parent_fd, name, os.O_RDONLY)
    except OSError as exc:
        raise CachedBlobError(f"Cannot open cached blob {digest}: {exc.strerror or exc}") from exc
    copied = 0
    expected_size = info.st_size if size is None else size
    compressed = hashlib.sha256()
    with os.fdopen(fd, "rb") as source:
        if info.st_size != expected_size:
            raise CachedBlobError(f"Cached blob size mismatch for {digest}.")
        while chunk := source.read(min(1 << 18, expected_size - copied + 1)):
            copied += len(chunk)
            if copied > expected_size:
                break
            compressed.update(chunk)
            if out is not None:
                out.write(chunk)
    if copied != expected_size:
        raise CachedBlobError(f"Cached blob size mismatch for {digest}.")
    if "sha256:" + compressed.hexdigest() != digest.lower():
        raise CachedBlobError(f"Cached blob digest mismatch for {digest}.")

    if out is None:
        return
    out.seek(0)
    if diff_id is not None:
        if out.read(2) != b"\x1f\x8b":
            raise RuntimeError(f"Cached build layer {digest} is missing its gzip header.")
        out.seek(0)
        plain = hashlib.sha256()
        try:
            with gzip.GzipFile(fileobj=out) as archive:
                while chunk := archive.read(1 << 18):
                    plain.update(chunk)
        except (OSError, EOFError, zlib.error) as exc:
            raise RuntimeError(f"Cached build layer {digest} has invalid gzip data.") from exc
        if "sha256:" + plain.hexdigest() != diff_id.lower():
            raise RuntimeError(f"Cached build layer DiffID mismatch for {digest}.")
    out.seek(0)


@contextlib.contextmanager
def verified_blob(
    path: str, digest: str, size: int | None, *, diff_id: str | None = None
) -> typing.Iterator[typing.BinaryIO]:
    """Read a verified blob from a private snapshot rather than its mutable cache inode."""
    try:
        parent_fd = open_blob_parent(path)
    except OSError as exc:
        raise CachedBlobError(f"Cannot open layer cache for {digest}: {exc.strerror or exc}") from exc
    with contextlib.ExitStack() as resources:
        resources.callback(os.close, parent_fd)
        try:
            blob = resources.enter_context(tempfile.TemporaryFile(dir=fd_path(parent_fd)))
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.ENOENT, errno.EPERM, errno.EROFS):
                raise
            blob = resources.enter_context(tempfile.TemporaryFile())
        snapshot_blob(parent_fd, os.path.basename(path), digest, size, blob, diff_id=diff_id)
        yield blob


def manifest_cache_path(image_ref: str, platform: Platform) -> str:
    """Return the manifest-cache path for (*image_ref*, *platform*)."""
    return _manifest_cache_path(image_ref, platform.format())


def _legacy_manifest_cache_path(image_ref: str, arch_pd: str) -> str:
    """The pre-platform key: the same string with the chroot-distro arch name."""
    return _manifest_cache_path(image_ref, arch_pd)


def _manifest_cache_path(image_ref: str, suffix: str) -> str:
    canonical = f"{canonical_ref(image_ref)}_{suffix}"
    # Total over every string, which strict UTF-8 is not: a byte on the
    # command line that is not UTF-8 arrives as a lone surrogate (a
    # --build-arg expanded into FROM, an `install` argument), and deriving
    # the key raised UnicodeEncodeError before any request could say the
    # reference was no good. `surrogatepass` changes nothing for a string
    # that encoded before, so no existing key moves.
    key = hashlib.sha256(canonical.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    return os.path.join(MANIFEST_CACHE_DIR, key + ".json")


def save_manifest_cache(
    image_ref: str,
    platform: Platform,
    manifest: dict,
    repo: str,
    image_config: dict,
) -> str:
    """Persist a manifest + image-config pair under the canonical cache key."""
    payload = {
        "manifest": manifest,
        "repo": repo,
        "image_config": image_config,
        "platform": platform.format(),
    }
    path = manifest_cache_path(image_ref, platform)
    data = json.dumps(payload, separators=(",", ":")).encode("ascii")
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    parent = open_blob_parent(path, create=True)
    try:
        with atomic_write(os.path.basename(path), binary_mode=True, dir_fd=parent, replacement_digest=digest) as fh:
            fh.write(data)
    finally:
        os.close(parent)
    return path


def load_manifest_cache(
    image_ref: str, platform: Platform
) -> tuple[dict[str, typing.Any] | None, str | None, dict[str, typing.Any]]:
    """Return (manifest, repo, image_config) from cache.

    On a cache miss (or read/parse error) returns ``(None, None, {})``. An entry
    that does not answer for *platform* is a miss too: the key already carries the
    platform, so what this catches is an entry composed by someone else, which on
    Termux is anything with write access to the bound $PREFIX. The old
    architecture-only key is read as a fallback, for an image built before the key
    carried the platform.
    """
    candidates = (
        (manifest_cache_path(image_ref, platform), True),
        (_legacy_manifest_cache_path(image_ref, platform.to_arch()), False),
    )
    for path, check_recorded in candidates:
        try:
            parent = open_blob_parent(path)
            try:
                data = _read_manifest_record(parent, os.path.basename(path))
            finally:
                os.close(parent)
            if not isinstance(data, dict):
                continue
            manifest, repo = data["manifest"], data["repo"]
            if not isinstance(repo, str) or not repo:
                continue
            manifest_layers(manifest, size_optional=True)
            if "config" in manifest:
                read_descriptor(manifest["config"], "Cached image config")
            image_config = data.get("image_config")
            if image_config is None:
                image_config = {}
        except (OSError, ValueError, KeyError, RuntimeError, RecursionError):
            continue
        recorded = data.get("platform")
        if check_recorded and "platform" in data and recorded != platform.format():
            log.debug("Ignoring %s: it records platform %s, not %s", path, recorded, platform)
            continue
        if not _config_is_for(image_config, platform):
            log.debug("Ignoring %s: its image config is not for %s", path, platform)
            continue
        return manifest, repo, image_config
    return None, None, {}


def _config_is_for(image_config: typing.Any, platform: Platform) -> bool:
    """True unless a cached image config declares a platform other than *platform*.

    Only what the document actually says is checked: a config carries `os` and
    `architecture` and rarely a `variant`. Older pulls could cache an empty
    config after a failed fetch. Only a conflicting declared field is a mismatch.
    """
    if not isinstance(image_config, dict) or (
        image_config.get("config") is not None and not isinstance(image_config["config"], dict)
    ):
        return False
    declared = {
        "os": platform.os,
        "architecture": platform.architecture,
        "variant": platform.variant,
    }
    for key, expected in declared.items():
        value = image_config.get(key, "")
        if not isinstance(value, str):
            return False
        if not value:
            continue
        if key == "variant":
            value = normalized_variant(platform.architecture, value)
        if value != expected:
            return False
    return True


def referenced_blob_digests() -> tuple[set[str], list[str]]:
    """Return (digests, unreadable) covering every cached image's blobs.

    *digests* is every blob digest the manifest cache names (the layers and
    the config descriptor, so an entry stays covered if a config blob ever
    reaches the layer cache as well). *unreadable* lists the entry paths
    that could not be parsed.

    A caller pruning the layer cache has to treat a non-empty *unreadable* as a
    reason to stop rather than as an absence of references: one truncated
    manifest would otherwise make every layer of an image the user still has
    look collectable. Only '<key>.json' entries are read: `atomic_write`'s
    in-flight temporaries carry a '.tmp' suffix and are half a file by
    definition.
    """
    digests: set[str] = set()
    unreadable: list[str] = []
    try:
        directory = open_blob_parent(os.path.join(MANIFEST_CACHE_DIR, "entry.json"))
    except FileNotFoundError:
        return digests, unreadable
    except OSError:
        return digests, [MANIFEST_CACHE_DIR]

    try:
        for name in sorted(dirfd.listdir_at(directory)):
            if not name.endswith(".json"):
                continue
            try:
                digests.update(read_blob_references(directory, name))
            except (OSError, ValueError, RecursionError):
                unreadable.append(os.path.join(MANIFEST_CACHE_DIR, name))
    except OSError:
        unreadable.append(MANIFEST_CACHE_DIR)
    finally:
        os.close(directory)
    return digests, unreadable


def _read_manifest_record(parent_fd: int, name: str) -> object:
    fd, _ = dirfd.open_regular_at(parent_fd, name, os.O_RDONLY)
    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(_MANIFEST_RECORD_LIMIT + 1)
    if len(raw) > _MANIFEST_RECORD_LIMIT:
        raise ValueError("Image manifest record is too large.")
    return json.loads(raw)


def read_blob_references(parent_fd: int, name: str, *, allow_empty: bool = False) -> set[str]:
    """Read all OCI blob references from a pinned manifest record."""
    data = _read_manifest_record(parent_fd, name)
    manifest = data.get("manifest") if isinstance(data, dict) else None
    if allow_empty and manifest == {}:
        return set()
    if not isinstance(manifest, dict) or not isinstance(manifest.get("layers"), list):
        raise ValueError("Invalid image manifest record.")
    result: set[str] = set()
    descriptors = list(manifest["layers"])
    if "config" in manifest:
        descriptors.append(manifest["config"])
    for descriptor in descriptors:
        digest = descriptor.get("digest") if isinstance(descriptor, dict) else None
        if not isinstance(digest, str) or not is_valid_digest(digest):
            raise ValueError("Invalid blob digest in image manifest record.")
        result.add(digest)
    return result


def all_layers_cached(layers: list) -> bool:
    """Return True iff every layer's bytes match its descriptor."""
    for layer in layers:
        digest = layer["digest"]
        path = layer_cache_path(digest)
        try:
            parent = open_blob_parent(path)
            try:
                snapshot_blob(parent, os.path.basename(path), digest, layer.get("size"), None)
            finally:
                os.close(parent)
        except (OSError, CachedBlobError):
            return False
    return True
