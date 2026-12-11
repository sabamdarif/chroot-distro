"""Tests for multi-connection segmented blob download in helpers/docker/layers.py."""

from __future__ import annotations

import hashlib
import io
import threading
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

import pytest

from chroot_distro.helpers.docker import cache, layers, pull
from chroot_distro.helpers.docker.layers import (
    _probe_blob,
    download_blob,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _FakeResp:
    """Minimal fake urllib response for testing."""

    def __init__(
        self,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        url: str = "https://registry-1.docker.io/v2/library/nextcloud/blobs/sha256:1234567890abcdef",
    ):
        self.status = status
        self._headers = headers or {}
        self._body = io.BytesIO(body)
        self.url = url
        self.headers = _FakeHeaders(self._headers)

    def read(self, n: int = -1) -> bytes:
        return self._body.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


class _FakeHeaders:
    def __init__(self, d: dict[str, str]):
        self._d = d

    def get(self, key: str, default: str = "") -> str:
        return self._d.get(key, default)


# ---------------------------------------------------------------------------
# _probe_blob tests
# ---------------------------------------------------------------------------


class TestProbeBlob:
    def test_probe_uses_cdn_get_metadata(self):
        response = _FakeResp(
            status=206, body=b"x", url="https://cdn.example.com/final.blob",
            headers={"Content-Length": "1", "Content-Range": "bytes 0-0/1024", "ETag": '\"cdn\"'},
        )
        transport = mock.Mock(open=mock.Mock(return_value=response))
        with mock.patch("chroot_distro.helpers.docker.layers.opener", return_value=transport):
            result = _probe_blob("https://registry-1.docker.io/v2/f", {})
        assert result is not None and result.range_ok
        assert result.content_length == 1024
        assert result.final_url == "https://cdn.example.com/final.blob"
        assert result.etag is None
        transport.open.assert_called_once()
        request = transport.open.call_args.args[0]
        assert request.get_method() == "GET"
        assert request.get_header("Range") == "bytes=0-0"

    def test_range_ignored(self):
        transport = mock.Mock(open=mock.Mock(return_value=_FakeResp(headers={"Content-Length": "2048"})))
        with mock.patch("chroot_distro.helpers.docker.layers.opener", return_value=transport):
            result = _probe_blob("https://registry-1.docker.io/v2/f", {})
        assert result is not None and not result.range_ok
        assert result.content_length == 2048

    def test_network_error(self):
        transport = mock.Mock(open=mock.Mock(side_effect=urllib.error.URLError("Connection refused")))
        with mock.patch("chroot_distro.helpers.docker.layers.opener", return_value=transport):
            assert _probe_blob("https://registry-1.docker.io/v2/f", {}) is None


def _digest(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()


@pytest.fixture
def blob_cache(tmp_path, monkeypatch):
    layer_dir = tmp_path / "layers"
    monkeypatch.setattr(cache, "LAYER_CACHE_DIR", str(layer_dir))
    monkeypatch.setattr("chroot_distro.helpers.download.MIN_SEGMENT_BYTES", 4)
    monkeypatch.setenv("CD_DOWNLOAD_MAX_RETRIES", "0")
    return layer_dir


def _response(body):
    return _FakeResp(body=body, headers={"Content-Length": str(len(body))})


def test_registry_range_failure_allows_fallback_and_sibling_download(blob_cache, monkeypatch):
    bodies = {body: _digest(body) for body in (b"first fixture: rejected ranges", b"second fixture: accepted ranges")}
    first, second = bodies
    fallback_started = threading.Event()
    requests = []
    buckets = []
    original_download = layers.download_blob
    monkeypatch.setenv("CD_DOWNLOAD_RATE_LIMIT", "100M")
    monkeypatch.setattr(pull, "layer_download_workers", lambda: 4)

    def transfer(*args, **kwargs):
        buckets.append(kwargs["bucket"])
        return original_download(*args, **kwargs)

    def network(request, *, timeout):
        assert request.get_header("Authorization") == "Bearer fixture"
        digest = request.full_url.rsplit("/", 1)[1]
        body = first if digest == bodies[first] else second
        byte_range = request.get_header("Range")
        requests.append((body, request.get_method(), byte_range))
        if byte_range is None:
            assert body == first
            fallback_started.set()
            return _response(body)
        if body == first:
            return _response(body)
        assert fallback_started.wait(3)
        start, end = map(int, byte_range.removeprefix("bytes=").split("-"))
        return _FakeResp(
            status=206, url=request.full_url, body=body[start:end + 1],
            headers={"Content-Range": f"bytes {start}-{end}/{len(body)}"},
        )

    monkeypatch.setattr(pull, "download_blob", transfer)
    monkeypatch.setattr(layers, "opener", lambda *_a: mock.Mock(open=network))
    monkeypatch.setattr(layers, "auth_opener", lambda: mock.Mock(open=network))
    descriptors = [{"digest": digest, "size": len(body)} for body, digest in bodies.items()]
    sizes = {entry["digest"]: entry["size"] for entry in descriptors}

    pull._download_layers_parallel("library/demo", descriptors, sizes, "Bearer fixture", "https://example.invalid",
                                   "demo")

    assert len(buckets) == 2 and buckets[0] is buckets[1] and buckets[0] is not None
    assert sum(body == first and method == "GET" and byte_range is None for body, method, byte_range in requests) == 1
    for body, digest in bodies.items():
        assert Path(cache.layer_cache_path(digest)).read_bytes() == body


@pytest.mark.parametrize("sizes,workers,expected", [
    ([40, 1], 4, [3, 1]),
    ([40, 40], 4, [2, 2]),
    ([40, 8, 1], 4, [2, 1, 1]),
    ([40, 40, 40], 2, [1, 1, 1]),
    ([40], 4, [4]),
])
def test_spare_connections_go_to_large_layers(blob_cache, monkeypatch, sizes, workers, expected):
    digests = [_digest(str(index).encode()) for index in range(len(sizes))]
    connections = {}
    monkeypatch.setattr(pull, "layer_download_workers", lambda: workers)

    def fetch(repo, digest, auth, **kwargs):
        connections[digest] = kwargs["connections"]

    monkeypatch.setattr(pull, "download_blob", fetch)
    pull._download_layers_parallel(
        "library/demo", [{"digest": digest} for digest in digests], dict(zip(digests, sizes)),
        "", "https://example.invalid", "demo",
    )
    assert [connections[digest] for digest in digests] == expected


def test_tiny_blob_uses_one_get_without_probing(blob_cache, monkeypatch, capsys):
    body = b"x"
    transport = mock.Mock(open=mock.Mock(return_value=_response(body)))
    monkeypatch.setattr(layers, "opener", mock.Mock(side_effect=AssertionError("unexpected range probe")))
    monkeypatch.setattr(layers, "auth_opener", lambda: transport)

    dest = download_blob("library/demo", _digest(body), "", expected_size=1, connections=4)

    assert Path(dest).read_bytes() == body
    transport.open.assert_called_once()
    assert transport.open.call_args.args[0].get_header("Range") is None
    assert "falling back" not in capsys.readouterr().err.lower()


@pytest.mark.parametrize("entry", ["corrupt", "symlink"])
def test_corrupt_cache_hit_is_replaced_even_with_zero_retries(blob_cache, monkeypatch, entry, tmp_path):
    body = b"good bytes"
    digest = _digest(body)
    blob_cache.mkdir()
    dest = Path(cache.layer_cache_path(digest))
    outside = tmp_path / "other"
    outside.write_bytes(b"bad  bytes")
    if entry == "corrupt":
        dest.write_bytes(outside.read_bytes())
    else:
        dest.symlink_to(outside)
    transport = mock.Mock(open=mock.Mock(return_value=_response(body)))
    monkeypatch.setattr(layers, "auth_opener", lambda: transport)

    assert download_blob("library/demo", digest, "", expected_size=len(body)) == str(dest)
    assert dest.read_bytes() == body
    assert not dest.is_symlink()
    assert outside.read_bytes() == b"bad  bytes"
    transport.open.assert_called_once()


def test_concurrent_writers_do_not_expose_partial_blobs(blob_cache, monkeypatch):
    import os

    body = b"verified bytes"
    digest = _digest(body)
    copying = threading.Barrier(3)
    published = threading.Barrier(2)
    finish = threading.Event()

    class Paused(_FakeResp):
        def read(self, size):
            chunk = super().read(size)
            if chunk:
                copying.wait(3)
                assert finish.wait(3)
            return chunk

    monkeypatch.setattr(layers, "auth_opener", lambda: mock.Mock(open=lambda *_a, **_k: Paused(body=body)))
    dest = Path(cache.layer_cache_path(digest))
    replace = os.replace

    def replace_together(source, target, **kwargs):
        replace(source, target, **kwargs)
        if target == dest.name:
            published.wait(3)

    monkeypatch.setattr(os, "replace", replace_together)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(download_blob, "library/demo", digest, "") for _ in range(2)]
        try:
            copying.wait(3)
            assert not dest.exists()
        finally:
            finish.set()
        assert [future.result() for future in futures] == [str(dest)] * 2
    with cache.verified_blob(str(dest), digest, len(body)) as stream:
        assert stream.read() == body
    assert list(blob_cache.iterdir()) == [dest]


def test_cache_stage_substitution_refuses_to_publish(blob_cache, monkeypatch):
    body = b"verified bytes"
    digest = _digest(body)
    dest = Path(cache.layer_cache_path(digest))

    class Replaced(_FakeResp):
        def read(self, size):
            chunk = super().read(size)
            if chunk:
                stage, = blob_cache.iterdir()
                stage.rename(blob_cache / "moved-original")
                stage.write_bytes(b"replacement")
            return chunk

    monkeypatch.setattr(layers, "auth_opener", lambda: mock.Mock(open=lambda *_a, **_k: Replaced(body=body)))
    with pytest.raises(OSError, match="staging file was replaced"):
        download_blob("library/demo", digest, "")
    assert not dest.exists()


def test_cache_snapshot_checks_the_bytes_read_during_inode_mutation(blob_cache):
    import os

    body = b"z" * ((1 << 18) + 100)
    digest = _digest(body)
    blob_cache.mkdir()
    dest = Path(cache.layer_cache_path(digest))
    dest.write_bytes(body)

    class Writer(io.BytesIO):
        def write(self, chunk):
            with dest.open("r+b") as live:
                live.seek(-1, os.SEEK_END)
                live.write(b"x")
            return super().write(chunk)

    fd = os.open(blob_cache, os.O_RDONLY)
    try:
        with pytest.raises(cache.CachedBlobError, match="digest mismatch"):
            cache.snapshot_blob(fd, dest.name, digest, len(body), Writer())
    finally:
        os.close(fd)


def test_blob_download_refuses_a_symlinked_cache_parent(blob_cache, monkeypatch, tmp_path):
    from chroot_distro import atomic

    monkeypatch.setattr(atomic, "_STATE_ROOTS", (str(tmp_path),))
    outside = tmp_path / "outside"
    outside.mkdir()
    blob_cache.symlink_to(outside, target_is_directory=True)
    transport = mock.Mock()
    monkeypatch.setattr(layers, "auth_opener", transport)

    with pytest.raises(OSError):
        download_blob("library/demo", _digest(b"fixture"), "")
    transport.assert_not_called()
    assert not list(outside.iterdir())


def test_failed_pull_joins_sibling_writer_before_releasing_the_cache(blob_cache, monkeypatch):
    started = threading.Event()
    finished = threading.Event()
    first, second = _digest(b"a"), _digest(b"b")

    def fetch(repo, digest, auth, *, abort_event, **kwargs):
        if digest == first:
            assert started.wait(2)
            raise RuntimeError("stop the pull")
        started.set()
        assert abort_event.wait(2)
        threading.Event().wait(0.05)
        finished.set()

    monkeypatch.setattr(pull, "download_blob", fetch)
    monkeypatch.setattr(pull, "layer_download_workers", lambda: 2)
    with pytest.raises(RuntimeError, match="stop the pull"):
        pull._download_layers_parallel(
            "library/demo", [{"digest": first}, {"digest": second}],
            {first: 1, second: 1}, "", "https://example.invalid", "demo",
        )
    assert finished.is_set()


def test_concurrent_destination_replacement_must_match_digest(blob_cache, monkeypatch):
    import os

    body = b"verified bytes"
    digest = _digest(body)
    dest = Path(cache.layer_cache_path(digest))
    replace = os.replace

    def replace_with_wrong_bytes(source, target, **kwargs):
        replace(source, target, **kwargs)
        if target == dest.name:
            impostor = blob_cache / "replacement"
            impostor.write_bytes(b"x" * len(body))
            replace(impostor, dest)

    monkeypatch.setattr(os, "replace", replace_with_wrong_bytes)
    transport = mock.Mock(open=mock.Mock(return_value=_response(body)))
    monkeypatch.setattr(layers, "auth_opener", lambda: transport)
    with pytest.raises(OSError, match="atomic destination was replaced"):
        download_blob("library/demo", digest, "")
