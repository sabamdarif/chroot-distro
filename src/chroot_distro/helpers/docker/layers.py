# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Fetch a verified layer into the content-addressed cache and apply it.

Cache hits are checked by digest and size, and corrupt files are replaced only
after a complete, verified transfer. Publication and validation use a pinned
cache directory. The descriptor digest pins ranged bytes without relying on a
registry or CDN's ETag. Small blobs skip probing. Range workers are scoped to
one blob so a recoverable failure can switch to a single connection while
sibling layers continue.

Layer consumers extract a private verified copy into a pinned rootfs. Whiteouts
are applied with the rest of the layer.
"""

import contextlib
import functools
import hashlib
import os
import sys
import threading
import typing
from collections.abc import Callable

if sys.version_info >= (3, 14):
    import tarfile
else:
    from backports.zstd import tarfile

from chroot_distro.atomic import atomic_write
from chroot_distro.constants import download_max_retries, download_rate_limit
from chroot_distro.helpers.docker.cache import (
    CachedBlobError,
    layer_cache_path,
    open_blob_parent,
    snapshot_blob,
    verified_blob,
)
from chroot_distro.helpers.docker.transport import (
    _ua,
    auth_opener,
    opener,
    registry_base_url,
    same_auth_origin,
)
from chroot_distro.helpers.download import (
    _SOCKET_TIMEOUT,
    InvalidBody,
    _check_abort,
    _compute_segments,
    _download_ranges,
    _download_whole,
    _FallbackToSingleError,
    _LiveResponses,
    _probe_url,
    _ProbeResult,
    new_request,
    retry_http,
)
from chroot_distro.helpers.tar_extract import extract_tar_stream, extract_tar_to_rootfs
from chroot_distro.message import log_info
from chroot_distro.progress import AggregateByteProgress
from chroot_distro.rate_limit import TokenBucket
from chroot_distro.syscalls.mount import fd_path


def _probe_blob(
    url: str,
    headers: dict[str, str],
    insecure: bool = False,
    *,
    abort_event: threading.Event | None = None,
    live_responses: _LiveResponses | None = None,
) -> _ProbeResult | None:
    transport = opener(insecure)

    @contextlib.contextmanager
    def open_probe(request):
        _check_abort(abort_event)
        with transport.open(request, timeout=_SOCKET_TIMEOUT) as resp, (
            live_responses.track(resp) if live_responses is not None else contextlib.nullcontext()
        ):
            _check_abort(abort_event)
            yield resp

    probe = _probe_url(url, headers, open_probe)
    if probe is None:
        return None
    return _ProbeResult(probe.content_length, probe.final_url, probe.range_ok)


class _LayerIntegrityError(RuntimeError):
    """The downloaded bytes disagreed with the layer descriptor."""


def download_blob(
    repo: str,
    digest: str,
    auth: str,
    base: str = "",
    *,
    byte_progress: AggregateByteProgress | None = None,
    abort_event: threading.Event | None = None,
    live_responses: _LiveResponses | None = None,
    connections: int = 1,
    insecure: bool = False,
    expected_size: int | None = None,
    bucket: TokenBucket | None = None,
) -> str:
    """Return a verified cache hit or download and publish a fresh blob."""
    dest = layer_cache_path(digest)
    algorithm, expected_hex = digest.split(":", 1)
    if algorithm.lower() != "sha256":
        raise RuntimeError(f"Unsupported layer digest algorithm '{algorithm}' (only sha256 is supported).")
    if len(expected_hex) != 64:
        raise RuntimeError(f"Malformed layer digest '{digest}'.")

    _check_abort(abort_event)
    parent = open_blob_parent(dest, create=True)
    name = os.path.basename(dest)
    try:
        try:
            snapshot_blob(parent, name, digest, expected_size, None)
        except CachedBlobError:
            pass
        else:
            if byte_progress is not None:
                byte_progress.add(expected_size or 0)
            return dest

        url_base = base if base.startswith(("http://", "https://")) else registry_base_url(base, insecure=insecure)
        url = f"{url_base}/v2/{repo}/blobs/{digest}"
        _fetch_blob(
            parent, name, url, digest, expected_size, auth, connections, insecure,
            byte_progress, abort_event, live_responses, bucket,
        )
        return dest
    finally:
        os.close(parent)


def _fetch_blob(
    parent: int,
    name: str,
    url: str,
    digest: str,
    expected_size: int | None,
    auth: str,
    connections: int,
    insecure: bool,
    byte_progress: AggregateByteProgress | None,
    abort_event: threading.Event | None,
    live_responses: _LiveResponses | None,
    bucket: TokenBucket | None,
) -> None:
    max_retries = download_max_retries()
    if bucket is None and (rate := download_rate_limit()) > 0:
        bucket = TokenBucket(rate)
    headers = {**_ua(), "Accept-Encoding": "identity"}
    if auth:
        headers["Authorization"] = auth
    label = digest.split(":", 1)[1][:12]
    progress = byte_progress or AggregateByteProgress(expected_size or 0, label=label)
    received = 0

    def publish(transfer: Callable[[Callable[[bytes], None]], object]) -> None:
        nonlocal received
        received = 0
        hasher = hashlib.sha256()
        with atomic_write(name, binary_mode=True, dir_fd=parent, replacement_digest=digest.lower()) as out:
            def write(chunk: bytes) -> None:
                nonlocal received
                out.write(chunk)
                hasher.update(chunk)
                received += len(chunk)

            transfer(write)
            _check_abort(abort_event)
            if expected_size is not None and received != expected_size:
                raise _LayerIntegrityError(f"Layer size mismatch for {digest}: expected {expected_size} bytes.")
            if "sha256:" + hasher.hexdigest() != digest.lower():
                raise _LayerIntegrityError(f"Layer integrity check failed for digest '{digest}'.")

    try:
        if connections > 1 and (expected_size is None or len(_compute_segments(expected_size, connections)) > 1):
            _check_abort(abort_event)
            probe = _probe_blob(
                url, headers, insecure=insecure, abort_event=abort_event, live_responses=live_responses,
            )
            if probe is not None and probe.range_ok and len(_compute_segments(probe.content_length, connections)) > 1 and (
                expected_size is None or expected_size == probe.content_length
            ):
                segment_headers = headers.copy()
                if not same_auth_origin(url, probe.final_url):
                    segment_headers.pop("Authorization", None)
                try:
                    publish(lambda write: _download_ranges(
                        probe, connections, segment_headers, write,
                        opener_factory=functools.partial(opener, insecure),
                        bucket=bucket, max_retries=max_retries, retry_delay=1, progress=progress,
                        abort_event=abort_event, live_responses=live_responses, scratch_dir=fd_path(parent),
                    ))
                    return
                except _FallbackToSingleError:
                    log_info(f"{label}: falling back to a single connection.")
                except _LayerIntegrityError:
                    progress.add(-probe.content_length)
                    log_info(f"{label}: ranged download failed verification. Retrying over a single connection.")

        request = new_request(url, headers=headers)
        transport = auth_opener() if not insecure else opener(insecure)

        def attempt() -> None:
            def stream(write: Callable[[bytes], None]) -> None:
                def report(chunk: bytes) -> None:
                    write(chunk)
                    progress.add(len(chunk))
                _download_whole(
                    request, transport.open, report, bucket=bucket, abort_event=abort_event,
                    live_responses=live_responses, expected_size=expected_size,
                )

            try:
                publish(stream)
            except BaseException:
                progress.add(-received)
                raise

        try:
            retry_http(
                attempt, what=f"Downloading layer {label}", max_retries=max_retries + 1,
                retry_delay=1, abort_event=abort_event,
            )
        except InvalidBody as exc:
            raise RuntimeError(str(exc)) from exc
    finally:
        if byte_progress is None:
            progress.clear()


def apply_layer(
    layer_path: str, rootfs_fd: int, *, digest: str | None = None, size: int | None = None,
) -> None:
    """Apply one OCI/Docker layer (gzipped tar) into the *rootfs_fd* tree.

    The rootfs is a **descriptor**, not a path: every member goes in as
    (dir_fd, name) beneath it, so nothing between the caller's check of the
    tree and the last byte written resolves its name a second time.
    """
    if digest is not None:
        apply_cached_layer(layer_path, digest, size, rootfs_fd)
        return
    try:
        extract_tar_to_rootfs(layer_path, rootfs_fd, handle_whiteouts=True)
    except tarfile.TarError as exc:
        raise OSError(f"Invalid image layer tar: {exc}") from exc


def apply_cached_layer(path: str, digest: str, size: int | None, rootfs_fd: int) -> None:
    """Verify compressed layer bytes before writing any part of the guest tree."""
    with verified_blob(path, digest, size) as layer:
        apply_layer_stream(layer, rootfs_fd)


def apply_layer_stream(layer: typing.BinaryIO, rootfs_fd: int) -> None:
    try:
        extract_tar_stream(layer, os.fstat(layer.fileno()).st_size, rootfs_fd, handle_whiteouts=True)
    except (tarfile.TarError, EOFError) as exc:
        raise OSError(f"Invalid image layer tar: {exc}") from exc


def materialize_rootfs(layers: list[dict[str, typing.Any]], rootfs_fd: int) -> None:
    """Rebuild one image's rootfs under *rootfs_fd* by applying its cached layers.

    The layers are read back out of the content-addressed cache the build wrote
    them into, so the tree is exactly the one the image describes, and a blob
    missing from the cache raises rather than yielding a truncated rootfs.
    """
    for layer in layers:
        digest = layer["digest"]
        layer_path = layer_cache_path(digest)
        apply_cached_layer(layer_path, digest, layer.get("size"), rootfs_fd)
