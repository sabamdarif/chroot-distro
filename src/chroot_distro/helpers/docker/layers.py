# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Fetch one layer blob into the content-addressed cache, and apply one into a rootfs.

`download_blob` is the only writer of the layer cache, and the digest is what makes
that safe: the file at `layer_cache_path(digest)` is either the verified bytes for that
digest or absent. The bytes are hashed as they land and compared *inside* the
`atomic_replace` block, so a mismatch raises before the rename publishes anything, and
an existing cache file is returned untouched. Only sha256 is accepted, and a digest
naming any other algorithm is refused rather than trusted unverified.

Two download shapes. With `connections > 1` the blob is probed for Range support and
split into segments downloaded in parallel, each into its own `.chunkN.tmp`, with a
`.chunks.json` recording the split so an interrupted download resumes instead of
restarting; a segment file already on disk counts toward the progress bar. Anything
that makes that impossible (no Range support, one segment, a failed worker) raises
`_FallbackToSingleError` and the single-connection path runs, which is a fallback in
speed only: it verifies the same way.

Segment requests use the registry's credential policy for both the probe URL
and any redirects the segment encounters.

SIGINT is handled rather than left to unwind. The signal handler sets the shared abort
event and closes every live response, because a worker blocked in `read()` on a socket
does not notice a cancelled future, and the pool would otherwise be joined at exit
while the download continued.

`apply_layer` extracts into a rootfs *descriptor*, never a path, so no name between the
caller's validation of the tree and the last byte written is resolved twice; whiteout
handling is on, because a layer's deletions are as much of its content as its files.
The segmented machinery is shared with `helpers/download.py` rather than duplicated,
which is why several of its private names are imported here.
"""

import contextlib
import functools
import hashlib
import json
import logging
import os
import shutil
import signal
import sys
import threading
import typing
from concurrent.futures import ThreadPoolExecutor, as_completed

if sys.version_info >= (3, 14):
    import tarfile
else:
    from backports.zstd import tarfile

from chroot_distro.atomic import atomic_replace
from chroot_distro.helpers.docker.cache import layer_cache_path, verified_blob
from chroot_distro.helpers.docker.transport import (
    _ua,
    auth_opener,
    opener,
    registry_base_url,
    same_auth_origin,
)
from chroot_distro.helpers.download import (
    _SOCKET_TIMEOUT,
    _compute_segments,
    _download_segment,
    _FallbackToSingleError,
    _LiveResponses,
    _probe_url,
    _ProbeResult,
    _Segment,
    new_request,
    retry_http,
)
from chroot_distro.helpers.tar_extract import extract_tar_stream, extract_tar_to_rootfs
from chroot_distro.message import log_info
from chroot_distro.progress import REDRAW_THRESHOLD_BYTES, AggregateByteProgress, clear_bar, draw_bytes_bar

log = logging.getLogger(__name__)

# 256 KiB per I/O call balances syscall overhead against memory use and gives
# threads more time between lock acquisitions on the shared progress counter.
_READ_CHUNK = 262144


# Transient network and SSL issues, all worth retrying.
def _probe_blob(url: str, headers: dict[str, str], insecure: bool = False) -> _ProbeResult | None:
    """Send HEAD (or fallback GET Range:0-0) to discover size + Range support.

    Uses ``auth_opener()`` (or ``opener(insecure)``) so that registry auth tokens
    and cross-host redirect stripping are handled correctly.

    Returns *None* on any network error so the caller can fall back silently.
    """
    op = auth_opener() if not insecure else opener(insecure)
    open_fn = functools.partial(op.open, timeout=_SOCKET_TIMEOUT)
    return _probe_url(url, headers, open_fn=open_fn)


def download_blob(
    repo: str,
    digest: str,
    auth: str,
    base: str = "",
    *,
    byte_progress: AggregateByteProgress | None = None,
    abort_event: threading.Event | None = None,
    live_responses: "_LiveResponses | None" = None,
    connections: int = 1,
    insecure: bool = False,
    expected_size: int | None = None,
) -> str:
    """Download a blob to the layer cache; return the local file path.

    *auth* is the Authorization value transport.get_auth_token() resolved,
    or '' for none.

    Checks the SHA-256 digest and any declared size before publishing the file.

    Retries up to the configured retry limit times on transient network / SSL
    failures with exponential backoff.
    """
    from chroot_distro.constants import download_max_retries, download_rate_limit
    from chroot_distro.rate_limit import TokenBucket

    max_retries = download_max_retries()
    rate = download_rate_limit()
    bucket = TokenBucket(rate) if rate > 0 else None

    dest = layer_cache_path(digest)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    if os.path.isfile(dest):
        return dest

    if ":" not in digest:
        raise RuntimeError(f"Malformed layer digest '{digest}'.")
    algo, expected_hex = digest.split(":", 1)
    if algo.lower() != "sha256":
        raise RuntimeError(f"Unsupported layer digest algorithm '{algo}' (only sha256 is supported).")

    if base and base.startswith(("http://", "https://")):
        url_base = base
    else:
        url_base = registry_base_url(base or "", insecure=insecure)
    url = f"{url_base}/v2/{repo}/blobs/{digest}"

    if connections > 1:
        chunks_meta_path = f"{dest}.chunks.json"
        segments = None
        try:
            probe_headers = {**_ua()}
            if auth:
                probe_headers["Authorization"] = auth
            probe = _probe_blob(url, probe_headers, insecure=insecure)

            if probe is not None and probe.range_ok and probe.content_length > 0:
                if os.path.isfile(chunks_meta_path):
                    try:
                        with open(chunks_meta_path, encoding="utf-8") as f:
                            meta = json.load(f)
                        if meta.get("total") == probe.content_length:
                            segments = [
                                _Segment(
                                    index=s["index"],
                                    start=s["start"],
                                    end=s["end"],
                                    tmp_path=s["tmp_path"],
                                )
                                for s in meta.get("segments", [])
                            ]
                    except Exception as exc:
                        log.debug("Failed to load docker layer download metadata: %s", exc)

                if not segments:
                    for i in range(connections + 5):
                        with contextlib.suppress(OSError):
                            os.remove(f"{dest}.chunk{i}.tmp")
                    with contextlib.suppress(OSError):
                        os.remove(chunks_meta_path)

                    segments = _compute_segments(probe.content_length, connections, dest)
                    if len(segments) == 1:
                        raise _FallbackToSingleError

                    try:
                        meta = {
                            "total": probe.content_length,
                            "segments": [
                                {
                                    "index": s.index,
                                    "start": s.start,
                                    "end": s.end,
                                    "tmp_path": s.tmp_path,
                                }
                                for s in segments
                            ],
                        }
                        with open(chunks_meta_path, "w", encoding="utf-8") as f:
                            json.dump(meta, f)
                    except Exception as exc:
                        log.warning("Failed to save docker layer download metadata: %s", exc)

                if len(segments) == 1:
                    raise _FallbackToSingleError

                progress = byte_progress or AggregateByteProgress(probe.content_length, label=expected_hex[:12])
                prev_sigint = signal.getsignal(signal.SIGINT)
                try:
                    already_downloaded = 0
                    for seg in segments:
                        if os.path.isfile(seg.tmp_path):
                            already_downloaded += os.path.getsize(seg.tmp_path)
                    if already_downloaded:
                        progress.add(already_downloaded)

                    seg_headers = {**_ua()}
                    if auth and same_auth_origin(url, probe.final_url):
                        seg_headers["Authorization"] = auth

                    local_abort = abort_event or threading.Event()
                    live = live_responses or _LiveResponses(lock=threading.Lock(), responses=set())

                    def _on_sigint(_signum, _frame):
                        local_abort.set()
                        live.close_all()
                        raise KeyboardInterrupt

                    with contextlib.suppress(ValueError):
                        signal.signal(signal.SIGINT, _on_sigint)
                    pool = ThreadPoolExecutor(max_workers=len(segments))
                    try:
                        futures = {
                            pool.submit(
                                _download_segment,
                                seg,
                                probe.final_url,
                                seg_headers,
                                progress,
                                local_abort,
                                bucket,
                                live,
                                opener_factory=functools.partial(opener, insecure),
                            ): seg
                            for seg in segments
                        }
                        for future in as_completed(futures):
                            future.result()
                    except KeyboardInterrupt:
                        local_abort.set()
                        live.close_all()
                        pool.shutdown(wait=False, cancel_futures=True)
                        raise
                    except Exception as exc:
                        local_abort.set()
                        live.close_all()
                        pool.shutdown(wait=False, cancel_futures=True)
                        raise _FallbackToSingleError from exc
                    else:
                        pool.shutdown(wait=True)

                    success = False
                    try:
                        with atomic_replace(dest) as tmp:
                            with open(tmp, "wb") as out:
                                for seg in sorted(segments, key=lambda s: s.index):
                                    with open(seg.tmp_path, "rb") as inp:
                                        shutil.copyfileobj(inp, out, length=1 << 20)
                                out.flush()
                                os.fsync(out.fileno())
                                downloaded = out.tell()

                            if expected_size is not None and downloaded != expected_size:
                                raise RuntimeError(f"Layer size mismatch for {digest}: expected {expected_size} bytes.")

                            # Still inside the atomic_replace block, so a digest
                            # mismatch raises before the rename publishes it.
                            hasher = hashlib.sha256()
                            with open(tmp, "rb") as fh_verify:
                                for chunk in iter(lambda: fh_verify.read(262144), b""):
                                    hasher.update(chunk)
                            actual_hex = hasher.hexdigest()
                            if actual_hex != expected_hex.lower():
                                raise RuntimeError(
                                    f"Layer integrity check failed for digest '{digest}': "
                                    f"expected {expected_hex}, got {actual_hex}."
                                )
                        success = True
                        return dest
                    finally:
                        if success:
                            for seg in segments:
                                with contextlib.suppress(OSError):
                                    os.remove(seg.tmp_path)
                            with contextlib.suppress(OSError):
                                os.remove(chunks_meta_path)
                finally:
                    with contextlib.suppress(NameError, ValueError):
                        signal.signal(signal.SIGINT, prev_sigint)
                    if byte_progress is None:
                        progress.clear()
        except _FallbackToSingleError as exc:
            log.debug("Multi-connection download not supported or failed, falling back to single connection: %s", exc)
            if connections > 1:
                log_info(
                    f"{expected_hex[:12]}: registry does not support ranged requests; "
                    f"downloading this layer over a single connection."
                )
        except Exception:
            raise

    headers = {**_ua()}
    if auth:
        headers["Authorization"] = auth
    req = new_request(url, headers=headers)

    def _attempt():
        if abort_event is not None and abort_event.is_set():
            raise KeyboardInterrupt
        hasher = hashlib.sha256()
        with atomic_replace(dest) as tmp:
            op = auth_opener() if not insecure else opener(insecure)
            with op.open(req, timeout=_SOCKET_TIMEOUT) as resp, open(tmp, "wb") as fh:
                if live_responses is not None:
                    live_responses.add(resp)
                total = int(resp.headers.get("Content-Length", 0))
                downloaded = 0
                unsent = 0  # bytes not yet reported to aggregate
                if byte_progress is None:
                    draw_bytes_bar(0, total, noun="downloaded")
                try:
                    while True:
                        if abort_event is not None and abort_event.is_set():
                            raise KeyboardInterrupt
                        chunk = resp.read(_READ_CHUNK)
                        if not chunk:
                            break
                        if expected_size is not None and downloaded + len(chunk) > expected_size:
                            raise RuntimeError(f"Layer size mismatch for {digest}: expected {expected_size} bytes.")
                        fh.write(chunk)
                        hasher.update(chunk)
                        chunk_len = len(chunk)
                        downloaded += chunk_len
                        if bucket:
                            bucket.consume(chunk_len)
                        if byte_progress is not None:
                            unsent += chunk_len
                            if unsent >= REDRAW_THRESHOLD_BYTES:
                                byte_progress.add(unsent)
                                unsent = 0
                        else:
                            draw_bytes_bar(downloaded, total, noun="downloaded")
                    if byte_progress is not None and unsent:
                        byte_progress.add(unsent)
                    if expected_size is not None and downloaded != expected_size:
                        raise RuntimeError(f"Layer size mismatch for {digest}: expected {expected_size} bytes.")
                    fh.flush()
                    os.fsync(fh.fileno())
                finally:
                    if live_responses is not None:
                        live_responses.discard(resp)
                    if byte_progress is None:
                        clear_bar()
            actual_hex = hasher.hexdigest()
            if actual_hex != expected_hex.lower():
                raise RuntimeError(
                    f"Layer integrity check failed for digest '{digest}': expected {expected_hex}, got {actual_hex}."
                )

    retry_http(
        _attempt,
        what=f"Downloading layer {expected_hex[:12]}",
        max_retries=max_retries,
        retry_delay=5,
        abort_event=abort_event,
    )
    return dest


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
        if not os.path.isfile(layer_path):
            raise RuntimeError(f"Layer blob {digest} is missing from the cache; cannot rebuild the rootfs.")
        apply_cached_layer(layer_path, digest, layer.get("size"), rootfs_fd)
