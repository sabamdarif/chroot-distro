"""Docker Hub search response and terminal output regressions."""

import io
from contextlib import nullcontext
import json
import sys
import urllib.error
import urllib.parse
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from chroot_distro.commands import search
from chroot_distro import cli, message


def _response(monkeypatch, body, length=None):
    response = io.BytesIO(body)
    response.headers = {} if length is None else {"Content-Length": str(length)}
    monkeypatch.setattr(search, "http_opener", lambda: Mock(open=Mock(return_value=response)))


def _http_error(status, headers=None):
    return urllib.error.HTTPError(search._HUB_SEARCH_URL, status, "reason-fixture", headers or {}, io.BytesIO())


@pytest.mark.parametrize("payload", [[], {}, {"results": {}}, {"results": None}])
def test_search_reports_an_invalid_response(monkeypatch, capsys, payload):
    _response(monkeypatch, json.dumps(payload).encode())
    with pytest.raises(SystemExit) as exc:
        search.command_search(SimpleNamespace(term="alpine"))
    assert exc.value.code == 1
    assert "unexpected response" in capsys.readouterr().err


def test_search_refuses_a_truncated_body(monkeypatch, capsys):
    _response(monkeypatch, b'{"results":[]}', length=100)
    with pytest.raises(SystemExit):
        search.command_search(SimpleNamespace(term="alpine"))
    assert "ended after" in capsys.readouterr().err


def test_search_refuses_an_oversized_body(monkeypatch, capsys):
    monkeypatch.setattr(search, "MAX_METADATA_BYTES", 8)
    _response(monkeypatch, b'{"results":[]}')
    with pytest.raises(SystemExit):
        search.command_search(SimpleNamespace(term="alpine"))
    assert "unexpected response" in capsys.readouterr().err


def test_search_filters_rows_escapes_controls_and_enforces_limit(monkeypatch, capsys):
    _response(monkeypatch, json.dumps({"results": [
        None, {"name": "INVALID"},
        {"name": "alpine", "star_count": "bad", "is_official": "yes", "short_description": "hello\x1b[2J"},
        {"name": "second"},
    ]}).encode())
    search.command_search(SimpleNamespace(term="name\x07", limit=1))
    err = capsys.readouterr().err
    assert "alpine" in err
    assert "hello\\e[2J" in err
    assert "\x1b[2J" not in err
    assert "\x07" not in err
    assert "[OK]" not in err
    assert "second" not in err


def test_search_treats_a_wholly_filtered_page_as_empty(monkeypatch, capsys):
    _response(monkeypatch, b'{"results":[{"name":"INVALID"}]}')
    search.command_search(SimpleNamespace(term="alpine\x07"))
    assert r"No images found for 'alpine\x07'" in capsys.readouterr().err


def test_quiet_search_suppresses_success_and_keeps_errors(monkeypatch, capsys):
    monkeypatch.setattr(search, "is_quiet", lambda: True)
    monkeypatch.setattr(search, "loading_line", nullcontext)
    _response(monkeypatch, b'{"results":[{"name":"alpine"}]}')
    search.command_search(SimpleNamespace(term="alpine"))
    assert capsys.readouterr().err == ""
    _response(monkeypatch, b"[]")
    with pytest.raises(SystemExit):
        search.command_search(SimpleNamespace(term="alpine"))
    assert "unexpected response" in capsys.readouterr().err


@pytest.mark.parametrize(("alias", "options", "limit"), [
    ("search", [], "25"),
    ("se", ["--limit", "900"], "100"),
    ("find", ["--limit", "-1"], "1"),
])
def test_search_cli_requests_only_the_first_page(monkeypatch, capsys, alias, options, limit):
    query = "one + two"
    response = io.BytesIO(b'{"next":"https://hub.example/unused","results":[{"name":"alpine"}]}')
    response.headers = {}
    open_ = Mock(return_value=response)
    monkeypatch.setattr(search, "http_opener", lambda: Mock(open=open_))
    monkeypatch.setattr(cli, "_ensure_root_user", Mock(side_effect=AssertionError("search elevated")))
    monkeypatch.setattr(message, "_quiet", False)
    monkeypatch.setattr(sys, "argv", ["chroot-distro", alias, *options, query])

    cli.main()

    open_.assert_called_once()
    request = open_.call_args.args[0]
    assert urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query) == {
        "query": [query], "page_size": [limit], "page": ["1"],
    }
    assert "alpine" in capsys.readouterr().err


@pytest.mark.parametrize(("headers", "delay"), [({}, 5), ({"Retry-After": "2"}, 5), ({"Retry-After": "7"}, 7)])
def test_search_retries_rate_limited_request(monkeypatch, capsys, headers, delay):
    error = _http_error(429, headers)
    response = io.BytesIO(b'{"results":[{"name":"alpine"}]}')
    response.headers = {}
    open_ = Mock(side_effect=[error, response])

    def wait(_seconds):
        assert error.fp.closed

    sleep = Mock(side_effect=wait)
    monkeypatch.setattr("time.sleep", sleep)
    monkeypatch.setattr(search, "http_opener", lambda: Mock(open=open_))
    monkeypatch.setattr(message, "_quiet", False)

    search.command_search(SimpleNamespace(term="alpine"))

    assert open_.call_count == 2
    sleep.assert_called_once_with(delay)
    err = capsys.readouterr().err
    assert f"retrying in {delay}s" in err
    assert "  alpine " in err


def test_quiet_search_reports_rate_limit_after_retries(monkeypatch, capsys):
    errors = [_http_error(429) for _ in range(5)]
    open_ = Mock(side_effect=errors)
    sleep = Mock()
    monkeypatch.setattr("time.sleep", sleep)
    monkeypatch.setattr(search, "http_opener", lambda: Mock(open=open_))
    monkeypatch.setattr(message, "_quiet", False)
    monkeypatch.setattr(sys, "argv", ["chroot-distro", "find", "--quiet", "alpine"])
    with pytest.raises(SystemExit) as caught:
        cli.main()
    assert caught.value.code == 1
    assert open_.call_count == 5
    assert sleep.call_args_list == [call(5)] * 4
    assert all(error.fp.closed for error in errors)
    err = capsys.readouterr().err
    assert "Docker Hub search failed (HTTP 429)" in err
    assert "retrying" not in err
    assert "reason-fixture" not in err


@pytest.mark.parametrize(("status", "headers"), [
    (429, {"Retry-After": "3600"}),
    (429, {"X-RateLimit-Remaining": "0"}),
    (503, {"Retry-After": "7"}),
])
def test_search_reports_nonretryable_http_error_at_once(monkeypatch, capsys, status, headers):
    error = _http_error(status, headers)
    open_ = Mock(side_effect=error)
    sleep = Mock()
    monkeypatch.setattr("time.sleep", sleep)
    monkeypatch.setattr(search, "http_opener", lambda: Mock(open=open_))

    with pytest.raises(SystemExit) as caught:
        search.command_search(SimpleNamespace(term="alpine"))

    assert caught.value.code == 1
    open_.assert_called_once()
    sleep.assert_not_called()
    assert error.fp.closed
    assert f"Docker Hub search failed (HTTP {status})" in capsys.readouterr().err
