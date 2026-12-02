"""Tests for multi-connection segmented download in helpers/download.py."""

from __future__ import annotations

import http.client
import io
import ssl
import urllib.error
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
            status=200,
            headers={"Content-Length": "1024", "Accept-Ranges": "bytes"},
            url="http://cdn.example.com/final.tar",
        )
        with mock.patch(HTTP_OPENER, return_value=_opener(resp)):
            result = _probe_server("http://example.com/file.tar", {})
        assert result is not None
        assert result.range_ok is True
        assert result.content_length == 1024
        assert result.final_url == "http://cdn.example.com/final.tar"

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

    def test_head_405_fallback_to_get(self):
        """HEAD returns 405 → fallback GET Range:0-0 → 206."""
        import urllib.error

        head_exc = urllib.error.HTTPError("http://example.com/file.tar", 405, "Method Not Allowed", {}, None)
        get_resp = _FakeResp(
            status=206,
            headers={"Content-Range": "bytes 0-0/4096"},
            body=b"\x00",
            url="http://cdn.example.com/final.tar",
        )

        call_count = 0

        def _urlopen_side_effect(req, *a, **kw):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise head_exc
            return get_resp

        with mock.patch(HTTP_OPENER, return_value=_opener(_urlopen_side_effect)):
            result = _probe_server("http://example.com/file.tar", {})
        assert result is not None
        assert result.range_ok is True
        assert result.content_length == 4096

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
            if req.get_method() == "HEAD":
                return _FakeResp(
                    headers={"Content-Length": str(8 * 1024 * 1024), "Accept-Ranges": "bytes", "ETag": '"stable"'}, url=redirected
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
            assert requests[0] == ("HEAD", original)
            assert requests[1:]
            assert all(request == ("GET", redirected) for request in requests[1:])
            assert "HTTP 403" in output

    @pytest.mark.parametrize("head", ["bad length", "bad status", "refused redirect"])
    def test_probe_diagnostics_omit_response_text(self, tmp_path, monkeypatch, capsys, head):
        token = "fixture-private-token"
        methods = []

        def open_response(req, **kwargs):
            methods.append(req.get_method())
            if req.get_method() == "HEAD":
                if head == "bad length":
                    return _FakeResp(headers={"Content-Length": token})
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
            assert methods == ["HEAD"]
            assert "--allow-insecure" in output
        else:
            assert methods == ["HEAD", "GET"]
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
# Two-stage Range detection tests
# ---------------------------------------------------------------------------


class TestTwoStageRangeDetection:
    """Tests for the two-stage HEAD → GET probe strategy."""

    def test_head_no_accept_ranges_but_range_works(self):
        """HEAD omits Accept-Ranges header; GET bytes=0-0 → 206.

        This is the primary scenario that was broken before: many CDNs
        support Range requests but don't include Accept-Ranges in HEAD.
        """
        head_resp = _FakeResp(
            status=200,
            headers={"Content-Length": "1048576"},  # no Accept-Ranges!
            url="http://cdn.example.com/final.tar",
        )
        get_resp = _FakeResp(
            status=206,
            headers={"Content-Range": "bytes 0-0/1048576"},
            body=b"\x00",
            url="http://cdn.example.com/final.tar",
        )

        call_count = 0

        def _urlopen_side_effect(req, *a, **kw):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                # HEAD request
                return head_resp
            # GET Range:0-0 request
            return get_resp

        with mock.patch(HTTP_OPENER, return_value=_opener(_urlopen_side_effect)):
            result = _probe_server("http://example.com/file.tar", {})

        assert result is not None
        assert result.range_ok is True
        assert result.content_length == 1048576
        assert call_count == 2  # HEAD + GET

    def test_head_no_accept_ranges_and_range_fails(self):
        """HEAD omits Accept-Ranges; GET bytes=0-0 → 200 (no range support)."""
        head_resp = _FakeResp(
            status=200,
            headers={"Content-Length": "1048576"},
            url="http://example.com/file.tar",
        )
        get_resp = _FakeResp(
            status=200,
            headers={"Content-Length": "1048576"},
            body=b"\x00",
            url="http://example.com/file.tar",
        )

        call_count = 0

        def _urlopen_side_effect(req, *a, **kw):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return head_resp
            return get_resp

        with mock.patch(HTTP_OPENER, return_value=_opener(_urlopen_side_effect)):
            result = _probe_server("http://example.com/file.tar", {})

        assert result is not None
        assert result.range_ok is False
        assert call_count == 2

    def test_head_accept_ranges_none_skips_get_probe(self):
        """Accept-Ranges: none → don't bother with GET probe."""
        resp = _FakeResp(
            status=200,
            headers={"Content-Length": "1024", "Accept-Ranges": "none"},
            url="http://example.com/file.tar",
        )

        call_count = 0

        def _urlopen_side_effect(req, *a, **kw):
            nonlocal call_count
            call_count += 1
            return resp

        with mock.patch(HTTP_OPENER, return_value=_opener(_urlopen_side_effect)):
            result = _probe_server("http://example.com/file.tar", {})

        assert result is not None
        assert result.range_ok is False
        assert call_count == 1  # Only HEAD, no GET probe

    def test_head_zero_content_length_skips_get_probe(self):
        """HEAD returns no Content-Length → no point probing ranges."""
        resp = _FakeResp(
            status=200,
            headers={},  # no Content-Length, no Accept-Ranges
            url="http://example.com/file.tar",
        )

        call_count = 0

        def _urlopen_side_effect(req, *a, **kw):
            nonlocal call_count
            call_count += 1
            return resp

        with mock.patch(HTTP_OPENER, return_value=_opener(_urlopen_side_effect)):
            result = _probe_server("http://example.com/file.tar", {})

        assert result is not None
        assert result.range_ok is False
        assert call_count == 1  # Only HEAD, no GET probe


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
        if handler.command == "HEAD":
            _reply(handler, 200, [
                ("Content-Length", len(body)), ("Accept-Ranges", "bytes"),
                ("ETag", 'W/"one"' if mode == "weak" else '"one"'),
            ])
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
        assert requests == [("HEAD", None), ("GET", None)]


def test_real_http_retries_only_the_unfinished_part_of_a_range(http_fixture, tmp_path):
    server, url = http_fixture
    body = bytes(range(32))
    ranges = []

    def reply(handler):
        if handler.command == "HEAD":
            _reply(handler, 200, [("Content-Length", len(body)), ("Accept-Ranges", "bytes"), ("ETag", '"one"')])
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
