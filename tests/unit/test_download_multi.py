"""Tests for multi-connection segmented download in helpers/download.py."""

from __future__ import annotations

import contextlib
import http.client
import io
import ssl
import threading
import urllib.error
from pathlib import Path
from unittest import mock

import pytest

from chroot_distro.helpers import download
from chroot_distro.helpers.download import (
    _compute_segments,
    is_retryable_http_error as _is_retryable,
    _probe_server,
    _ProbeResult,
    download_file,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _opener(obj):
    """An opener-shaped stand-in for http_opener(): *obj* is what .open() yields."""
    opener = mock.MagicMock()
    if isinstance(obj, BaseException) or callable(obj):
        opener.open.side_effect = obj
    else:
        opener.open.return_value = obj
    return opener


HTTP_OPENER = "chroot_distro.helpers.download.http_opener"


class _FakeResp:
    """Minimal fake urllib response for testing."""

    def __init__(
        self,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        url: str = "http://example.com/file.tar",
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
# _probe_server tests
# ---------------------------------------------------------------------------


class TestProbeServer:
    """Tests for _probe_server()."""

    def test_range_ok(self):
        resp = _FakeResp(
            status=206,
            headers={"Content-Length": "1", "Content-Range": "bytes 0-0/1024", "ETag": '"cdn"'},
            body=b"x",
            url="http://cdn.example.com/final.tar",
        )
        with mock.patch(HTTP_OPENER, return_value=_opener(resp)):
            result = _probe_server("http://example.com/file.tar", {})
        assert result is not None
        assert result.range_ok is True
        assert result.content_length == 1024
        assert result.final_url == "http://cdn.example.com/final.tar"
        assert result.etag == '"cdn"'

    def test_no_range_header(self):
        resp = _FakeResp(
            status=200,
            headers={"Content-Length": "2048"},
        )
        with mock.patch(HTTP_OPENER, return_value=_opener(resp)):
            result = _probe_server("http://example.com/file.tar", {})
        assert result is not None
        assert result.range_ok is False
        assert result.content_length == 2048

    def test_range_none(self):
        resp = _FakeResp(
            status=200,
            headers={"Content-Length": "512", "Accept-Ranges": "none"},
        )
        with mock.patch(HTTP_OPENER, return_value=_opener(resp)):
            result = _probe_server("http://example.com/file.tar", {})
        assert result is not None
        assert result.range_ok is False

    def test_http_error_disables_ranges(self):
        error = urllib.error.HTTPError("http://example.com/file.tar", 416, "Unsatisfiable", {}, None)
        transport = _opener(error)
        with mock.patch(HTTP_OPENER, return_value=transport):
            assert _probe_server("http://example.com/file.tar", {}) is None
        transport.open.assert_called_once()

    def test_network_error(self):
        import urllib.error

        with mock.patch(
            HTTP_OPENER,
            return_value=_opener(urllib.error.URLError("Connection refused")),
        ):
            result = _probe_server("http://example.com/file.tar", {})
        assert result is None


# ---------------------------------------------------------------------------
# _compute_segments tests
# ---------------------------------------------------------------------------


class TestComputeSegments:
    """Tests for _compute_segments()."""

    def test_even_split(self):
        total = 32 * 1024 * 1024  # 32 MiB, well above MIN_SEGMENT_BYTES
        segs = _compute_segments(total, 4)
        assert len(segs) == 4
        # No gaps, no overlap
        for i in range(len(segs) - 1):
            assert segs[i].end + 1 == segs[i + 1].start
        assert segs[0].start == 0
        assert segs[-1].end == total - 1

    def test_remainder_absorbed_by_last(self):
        total = 32 * 1024 * 1024 + 1  # not evenly divisible
        segs = _compute_segments(total, 4)
        assert len(segs) == 4
        assert segs[-1].end == total - 1
        total_bytes = sum(s.end - s.start + 1 for s in segs)
        assert total_bytes == total

    def test_min_segment_enforcement(self):
        """6 MiB file with n=4 and MIN=4MiB → reduces to 1 segment."""
        total = 6 * 1024 * 1024  # 6 MiB
        segs = _compute_segments(total, 4)
        assert len(segs) == 1
        assert segs[0].start == 0
        assert segs[0].end == total - 1

    def test_large_file_keeps_requested_segments(self):
        """32 MiB file with n=4 → all 4 segments."""
        total = 32 * 1024 * 1024
        segs = _compute_segments(total, 4)
        assert len(segs) == 4


# ---------------------------------------------------------------------------
# download_file integration tests
# ---------------------------------------------------------------------------


class TestDownloadFile:
    """Integration tests for download_file() dispatcher."""

    @pytest.mark.parametrize("workers", [1, 2])
    def test_response_diagnostics_do_not_expose_redirect_url(self, tmp_path, monkeypatch, capsys, workers):
        original = "https://example.com/archive.tar"
        redirected = "https://user:password@cdn.example.net/signed-path?token=secret#fragment"
        requests = []

        def open_response(req, **kwargs):
            requests.append((req.get_method(), req.full_url))
            if req.get_header("Range") == "bytes=0-0":
                return _FakeResp(
                    status=206, body=b"x", url=redirected,
                    headers={"Content-Length": "1", "Content-Range": f"bytes 0-0/{8 * 1024 * 1024}", "ETag": '"stable"'},
                )
            code = 503 if workers == 1 else 403
            raise urllib.error.HTTPError(redirected, code, f"Echoed {redirected}", {}, None)

        monkeypatch.setattr("chroot_distro.constants.layer_download_workers", lambda: workers)
        monkeypatch.setattr(download, "http_opener", lambda **kwargs: _opener(open_response))

        with pytest.raises(RuntimeError) as failure:
            download_file(original, tmp_path / "file.tar", max_retries=1, retry_delay=0)

        output = capsys.readouterr().err + str(failure.value)
        assert "https://example.com" in output
        assert all(value not in output for value in ("cdn.example.net", "password", "signed-path", "secret", "fragment"))
        if workers == 1:
            assert requests == [("GET", original)] * 2
            assert "HTTP 503" in output
        else:
            assert requests[0] == ("GET", original)
            assert requests[1:]
            assert all(request == ("GET", redirected) for request in requests[1:])
            assert "HTTP 403" in output

    @pytest.mark.parametrize("head", ["bad length", "bad status", "refused redirect"])
    def test_probe_diagnostics_omit_response_text(self, tmp_path, monkeypatch, capsys, head):
        token = "fixture-private-token"
        methods = []

        def open_response(req, **kwargs):
            methods.append(req.get_method())
            if req.get_header("Range") == "bytes=0-0":
                if head == "bad length":
                    return _FakeResp(status=206, body=b"x", headers={"Content-Length": token, "Content-Range": "bytes 0-0/1024"})
                if head == "refused redirect":
                    download.check_redirect(req.full_url, f"http://example.net/archive.tar?token={token}")
            raise http.client.BadStatusLine(token)

        monkeypatch.setattr("chroot_distro.constants.layer_download_workers", lambda: 2)
        monkeypatch.setattr(download, "http_opener", lambda **kwargs: _opener(open_response))

        with pytest.raises(RuntimeError) as failure:
            download_file("https://example.com/archive.tar", tmp_path / "file.tar", max_retries=0)

        output = capsys.readouterr().err + str(failure.value)
        assert token not in output
        if head == "refused redirect":
            assert methods == ["GET"]
            assert "--allow-insecure" in output
        else:
            assert methods == ["GET", "GET"]
            assert "invalid or incomplete HTTP response" in output

    def test_malformed_get_length_keeps_destination_and_hides_header(self, tmp_path, monkeypatch, capsys):
        token = "fixture-private-token"
        dest = tmp_path / "file.tar"
        dest.write_bytes(b"previous file")
        response = _FakeResp(headers={"Content-Length": token}, body=b"unverified file")
        monkeypatch.setattr("chroot_distro.constants.layer_download_workers", lambda: 1)
        monkeypatch.setattr(download, "http_opener", lambda **kwargs: _opener(response))

        with pytest.raises(RuntimeError, match="Cannot download") as failure:
            download_file("https://example.com/archive.tar", str(dest))

        assert token not in capsys.readouterr().err + str(failure.value)
        assert dest.read_bytes() == b"previous file"

    def test_single_connection_when_workers_1(self, tmp_path):
        dest = str(tmp_path / "file.tar")
        body = b"hello world"
        resp = _FakeResp(status=200, headers={"Content-Length": str(len(body))}, body=body)

        with (
            mock.patch("chroot_distro.constants.layer_download_workers", return_value=1),
            mock.patch(HTTP_OPENER, return_value=_opener(resp)),
        ):
            download_file("http://example.com/file.tar", dest)

        with open(dest, "rb") as f:
            assert f.read() == body

    def test_fallback_when_no_range_support(self, tmp_path):
        dest = str(tmp_path / "file.tar")
        body = b"data" * 100

        # _probe_server returns range_ok=False → falls back to _download_single
        fake_probe = _ProbeResult(content_length=len(body), final_url="http://example.com/file.tar", range_ok=False)
        single_resp = _FakeResp(
            status=200,
            headers={"Content-Length": str(len(body))},
            body=body,
        )

        with (
            mock.patch("chroot_distro.constants.layer_download_workers", return_value=4),
            mock.patch("chroot_distro.helpers.download._probe_server", return_value=fake_probe),
            mock.patch(HTTP_OPENER, return_value=_opener(single_resp)),
        ):
            download_file("http://example.com/file.tar", dest)

        with open(dest, "rb") as f:
            assert f.read() == body


# ---------------------------------------------------------------------------
# Constants tests
# ---------------------------------------------------------------------------


class TestConstants:
    """Tests for download-related constants."""

    def test_min_segment_bytes_value(self):
        from chroot_distro.constants import MIN_SEGMENT_BYTES

        assert MIN_SEGMENT_BYTES == 4 * 1024 * 1024

    def test_layer_download_workers_env(self, monkeypatch):
        from chroot_distro.constants import layer_download_workers

        monkeypatch.setenv("CD_DOWNLOAD_WORKERS", "3")
        assert layer_download_workers() == 3

    def test_layer_download_workers_clamp(self, monkeypatch):
        from chroot_distro.constants import MAX_LAYER_DOWNLOAD_WORKERS, layer_download_workers

        monkeypatch.setenv("CD_DOWNLOAD_WORKERS", "99")
        assert layer_download_workers() == MAX_LAYER_DOWNLOAD_WORKERS

    def test_layer_download_workers_invalid(self, monkeypatch):
        from chroot_distro.constants import DEFAULT_LAYER_DOWNLOAD_WORKERS, layer_download_workers

        monkeypatch.setenv("CD_DOWNLOAD_WORKERS", "abc")
        assert layer_download_workers() == DEFAULT_LAYER_DOWNLOAD_WORKERS


# ---------------------------------------------------------------------------
# Range detection tests
# ---------------------------------------------------------------------------


class TestRangeDetection:
    @pytest.mark.parametrize("hint", [None, "bytes", "none"])
    def test_probe_checks_get_instead_of_range_hint(self, hint):
        headers = {"Content-Range": "bytes 0-0/1048576"}
        if hint is not None:
            headers["Accept-Ranges"] = hint
        response = _FakeResp(status=206, headers=headers, body=b"x")
        transport = _opener(response)
        with mock.patch(HTTP_OPENER, return_value=transport):
            result = _probe_server("http://example.com/file.tar", {})
        assert result is not None and result.range_ok
        assert result.content_length == 1048576
        transport.open.assert_called_once()
        request = transport.open.call_args.args[0]
        assert request.get_method() == "GET"
        assert request.get_header("Range") == "bytes=0-0"
        assert request.get_header("Accept-encoding") == "identity"

    @pytest.mark.parametrize("headers,body", [
        ({"Content-Range": "bytes 1-1/100"}, b"x"),
        ({"Content-Range": "bytes 0-1/100"}, b"xx"),
        ({"Content-Range": "bytes 0-0/100", "Content-Length": "2"}, b"x"),
        ({"Content-Range": "bytes 0-0/100", "Content-Encoding": "gzip"}, b"x"),
        ({"Content-Range": "bytes 0-0/100"}, b""),
        ({"Content-Range": "bytes 0-0/100"}, b"xx"),
    ])
    def test_probe_refuses_invalid_range(self, headers, body):
        response = _FakeResp(status=206, headers=headers, body=body)
        with mock.patch(HTTP_OPENER, return_value=_opener(response)):
            assert _probe_server("http://example.com/file.tar", {}) is None


# ---------------------------------------------------------------------------
# _is_retryable tests
# ---------------------------------------------------------------------------


class TestIsRetriable:
    """Tests for _is_retryable() expanded coverage."""

    def test_timeout_error(self):
        assert _is_retryable(TimeoutError("connection timed out")) is True

    def test_ssl_error(self):
        assert _is_retryable(ssl.SSLError("SSL handshake failed")) is True

    def test_connection_reset(self):
        assert _is_retryable(ConnectionResetError("reset by peer")) is True

    def test_broken_pipe(self):
        assert _is_retryable(BrokenPipeError("broken pipe")) is True

    def test_os_error(self):
        assert _is_retryable(OSError("network unreachable")) is True

    def test_http_500(self):
        exc = urllib.error.HTTPError("http://x", 500, "Server Error", {}, None)
        assert _is_retryable(exc) is True

    def test_http_404_not_retriable(self):
        exc = urllib.error.HTTPError("http://x", 404, "Not Found", {}, None)
        assert _is_retryable(exc) is False

    def test_value_error_not_retriable(self):
        assert _is_retryable(ValueError("bad value")) is False

    def test_url_error_with_timeout_reason(self):
        exc = urllib.error.URLError(TimeoutError("timed out"))
        assert _is_retryable(exc) is True


@pytest.fixture
def http_fixture(monkeypatch):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.server.reply(self)

        def do_GET(self):
            self.server.reply(self)

        def log_message(self, *_args):
            pass

    try:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    except PermissionError:
        pytest.skip("loopback sockets are unavailable")
    thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
    monkeypatch.setattr(download, "MIN_SEGMENT_BYTES", 8)
    monkeypatch.setenv("no_proxy", "*")
    thread.start()
    try:
        yield server, f"http://127.0.0.1:{server.server_port}/archive"
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def _reply(handler, status, headers, body=b""):
    handler.send_response(status)
    for header, value in headers:
        handler.send_header(header, str(value))
    handler.end_headers()
    if body:
        try:
            handler.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


@pytest.mark.parametrize("mode", ["valid", "ignored", "misaligned", "length changed", "etag changed", "encoded", "weak", "416"])
def test_real_http_range_validation(http_fixture, tmp_path, mode):
    server, url = http_fixture
    body = bytes(range(32))
    whole = b"complete new version"
    requests = []

    def reply(handler):
        byte_range = handler.headers.get("Range")
        requests.append((handler.command, byte_range))
        if byte_range == "bytes=0-0":
            _reply(handler, 206, [
                ("Content-Length", 1), ("Content-Range", f"bytes 0-0/{len(body)}"),
                ("ETag", 'W/"one"' if mode == "weak" else '"one"'),
            ], body[:1])
        elif not byte_range or mode == "ignored":
            _reply(handler, 200, [("Content-Length", len(whole))], whole)
        elif mode == "416":
            _reply(handler, 416, [])
        else:
            assert handler.headers.get("If-Range") == '"one"'
            start, end = map(int, byte_range.removeprefix("bytes=").split("-"))
            headers = [
                ("Content-Range", f"bytes {start + (mode == 'misaligned')}-{end}/{len(body) + (mode == 'length changed')}"),
                ("ETag", '"two"' if mode == "etag changed" else '"one"'),
                ("Content-Length", end - start + 1),
            ]
            if mode == "encoded":
                headers.append(("Content-Encoding", "gzip"))
            _reply(handler, 206, headers, body[start:end + 1])

    server.reply = reply
    destination = tmp_path / "archive"
    legacy = tmp_path / "archive.chunks.json"
    legacy.write_text("stale download metadata")
    download_file(url, destination, max_retries=0, connections=2)

    assert destination.read_bytes() == (body if mode == "valid" else whole)
    assert legacy.read_text() == "stale download metadata"
    assert requests.count(("GET", None)) == (0 if mode == "valid" else 1)
    if mode == "weak":
        assert requests == [("GET", "bytes=0-0"), ("GET", None)]


def test_real_http_retries_only_the_unfinished_part_of_a_range(http_fixture, tmp_path, monkeypatch):
    server, url = http_fixture
    body = bytes(range(32))
    ranges = []
    monkeypatch.setattr(download, "MIN_SEGMENT_BYTES", 16)

    def reply(handler):
        if handler.headers.get("Range") == "bytes=0-0":
            _reply(handler, 206, [
                ("Content-Length", 1), ("Content-Range", f"bytes 0-0/{len(body)}"), ("ETag", '"one"'),
            ], body[:1])
            return
        byte_range = handler.headers["Range"]
        ranges.append(byte_range)
        start, end = map(int, byte_range.removeprefix("bytes=").split("-"))
        result = body[start:start + 5] if start == 0 else body[start:end + 1]
        _reply(handler, 206, [
            ("Content-Range", f"bytes {start}-{end}/{len(body)}"),
            ("ETag", '"one"'), ("Content-Length", end - start + 1),
        ], result)

    server.reply = reply
    destination = tmp_path / "archive"
    download_file(url, destination, max_retries=1, retry_delay=0, connections=2)

    assert destination.read_bytes() == body
    assert sorted(ranges) == ["bytes=0-15", "bytes=16-31", "bytes=5-15"]


@pytest.mark.parametrize("mode", ["complete", "retry", "fallback"])
def test_idle_worker_helps_a_slow_range(http_fixture, tmp_path, monkeypatch, mode):
    server, url = http_fixture
    body = bytes(range(128))
    slow_started = threading.Event()
    release_slow = threading.Event()
    ranges = []
    stolen = []
    totals = []
    progress = download.AggregateByteProgress

    def track(total, **kwargs):
        tracker = progress(total, **kwargs)
        totals.append(tracker)
        return tracker

    monkeypatch.setattr(download, "AggregateByteProgress", track)

    def reply(handler):
        byte_range = handler.headers.get("Range")
        ranges.append(byte_range)
        if byte_range is None:
            _reply(handler, 200, [("Content-Length", len(body))], body)
            return
        start, end = map(int, byte_range.removeprefix("bytes=").split("-"))
        headers = [
            ("Content-Length", end - start + 1), ("Content-Range", f"bytes {start}-{end}/{len(body)}"),
            ("ETag", '"one"'),
        ]
        if (start, end) == (0, 63):
            _reply(handler, 206, headers, body[:8])
            handler.wfile.flush()
            slow_started.set()
            if release_slow.wait(3):
                with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                    handler.wfile.write(body[8:64])
            return
        if start >= 64:
            assert slow_started.wait(3)
        elif start > 0:
            stolen.append((start, end))
            if mode == "fallback":
                release_slow.set()
                _reply(handler, 200, [("Content-Length", len(body))], body)
                return
            if mode == "retry" and len(stolen) == 1:
                _reply(handler, 206, headers, body[start:start + 3])
                return
            release_slow.set()
        _reply(handler, 206, headers, body[start:end + 1])

    server.reply = reply
    destination = tmp_path / "archive"
    try:
        download_file(url, destination, max_retries=1, retry_delay=0, connections=2)
    finally:
        release_slow.set()

    assert destination.read_bytes() == body
    assert stolen
    assert all(0 < start <= end < 64 for start, end in stolen)
    assert ranges.count(None) == (1 if mode == "fallback" else 0)
    assert sum(tracker._done for tracker in totals) == len(body)
    if mode == "retry":
        assert stolen[1] == (stolen[0][0] + 3, stolen[0][1])


@pytest.mark.parametrize("corrupt", [False, True])
def test_registry_get_redirect_uses_digest_instead_of_head_etag(http_fixture, tmp_path, monkeypatch, corrupt):
    import hashlib
    from chroot_distro.helpers.docker import cache, layers

    server, url = http_fixture
    body = bytes(range(128))
    digest = "sha256:" + hashlib.sha256(body).hexdigest()
    requests = []
    monkeypatch.setattr(cache, "LAYER_CACHE_DIR", str(tmp_path / "layers"))

    def reply(handler):
        byte_range = handler.headers.get("Range")
        requests.append((handler.command, byte_range))
        if handler.path.startswith("/v2/"):
            assert handler.headers["Authorization"] == "Bearer fixture"
            if handler.command == "HEAD":
                _reply(handler, 200, [
                    ("Content-Length", len(body)), ("Accept-Ranges", "bytes"), ("ETag", '"registry"'),
                ])
            else:
                _reply(handler, 307, [("Location", f"http://localhost:{server.server_port}/cdn/blob")])
            return
        assert handler.headers.get("Authorization") is None
        assert handler.headers.get("If-Range") is None
        if byte_range is None:
            _reply(handler, 200, [("Content-Length", len(body))], body)
            return
        start, end = map(int, byte_range.removeprefix("bytes=").split("-"))
        data = b"x" * (end - start + 1) if corrupt and end > 0 else body[start:end + 1]
        _reply(handler, 206, [
            ("Content-Length", len(data)), ("Content-Range", f"bytes {start}-{end}/{len(body)}"),
            ("ETag", '"cdn"' if end == 0 else '"other-cdn"'),
        ], data)

    server.reply = reply
    dest = layers.download_blob(
        "library/demo", digest, "Bearer fixture", base=url.rsplit("/", 1)[0], connections=2,
        expected_size=len(body),
    )

    assert Path(dest).read_bytes() == body
    assert all(method == "GET" for method, _ in requests)
    assert requests.count(("GET", None)) == (2 if corrupt else 0)
    assert any(byte_range not in (None, "bytes=0-0") for _, byte_range in requests)


@pytest.mark.parametrize("mode", ["truncated", "unsolicited 206", "duplicate length", "length and chunked"])
def test_real_http_rejects_bad_whole_body_without_publishing(http_fixture, tmp_path, mode):
    server, url = http_fixture
    destination = tmp_path / "archive"
    destination.write_bytes(b"previous")
    requests = []

    def reply(handler):
        requests.append(handler.command)
        status = 200
        headers = [("Content-Length", 5)]
        if mode == "unsolicited 206":
            status = 206
            headers = [("Content-Length", 1), ("Content-Range", "bytes 0-0/5")]
        elif mode == "duplicate length":
            headers += [("Content-Length", 1)]
        elif mode == "length and chunked":
            headers += [("Transfer-Encoding", "chunked")]
        _reply(handler, status, headers, b"a")

    server.reply = reply
    with pytest.raises(RuntimeError, match="Cannot download"):
        download_file(url, destination, max_retries=1, retry_delay=0, connections=1)
    assert destination.read_bytes() == b"previous"
    assert requests == ["GET"] * (2 if mode == "truncated" else 1)
