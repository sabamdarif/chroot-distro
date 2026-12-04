import json
import threading
from unittest.mock import MagicMock, patch

import pytest

from chroot_distro.progress import (
    ByteCounter,
    clear_bar,
    draw_bytes_bar,
    draw_count_bar,
    fmt_size,
    loading_line,
    progress_active,
)


def test_fmt_size():
    assert fmt_size(500) == "500 B"
    assert fmt_size(1024) == "1.0 KiB"
    assert fmt_size(1024 * 1024) == "1.0 MiB"
    assert fmt_size(1024 * 1024 * 1024) == "1.0 GiB"


def test_byte_counter():
    mock_fh = MagicMock()
    mock_fh.read.return_value = b"12345"
    bc = ByteCounter(mock_fh)
    assert bc.read(5) == b"12345"
    assert bc.count == 5

    buf = bytearray(5)
    mock_fh.readinto.return_value = 5
    assert bc.readinto(buf) == 5
    assert bc.count == 10


def test_progress_active():
    with patch("chroot_distro.progress.is_quiet", return_value=False):
        assert progress_active() is True
    with patch("chroot_distro.progress.is_quiet", return_value=True):
        assert progress_active() is False


@patch("chroot_distro.progress.progress_active", return_value=True)
@patch("chroot_distro.progress.tty_safe_for_writes", return_value=True)
@patch("sys.stderr.write")
@patch("sys.stderr.flush")
def test_draw_bytes_bar_tty(mock_flush, mock_write, mock_tty_safe, mock_active):
    from chroot_distro.message import _COLORS

    with patch("sys.stderr.isatty", return_value=True), patch("chroot_distro.progress.C", _COLORS):
        # TTY with total
        draw_bytes_bar(50, 100, label="test", noun="downloaded")
        mock_write.assert_called_with(
            "\r\x1b[0m\x1b[34m[\x1b[0m\x1b[32m*\x1b[0m\x1b[34m] \x1b[0m\x1b[36mtest: [##########----------]  50%  50 B / 100 B\x1b[K\x1b[0m"
        )
        mock_flush.assert_called()

        mock_write.reset_mock()
        # TTY without total
        draw_bytes_bar(50, 0, label="test", noun="downloaded")
        mock_write.assert_called_with(
            "\r\x1b[0m\x1b[34m[\x1b[0m\x1b[32m*\x1b[0m\x1b[34m] \x1b[0m\x1b[36mtest: 50 B downloaded...\x1b[K\x1b[0m"
        )


@patch("chroot_distro.progress.progress_active", return_value=True)
@patch("chroot_distro.progress.tty_safe_for_writes", return_value=True)
@patch("sys.stderr.write")
@patch("sys.stderr.flush")
def test_draw_bytes_bar_non_tty(mock_flush, mock_write, mock_tty_safe, mock_active):
    from chroot_distro.progress import _last_non_tty_bytes, _last_non_tty_pct

    _last_non_tty_pct.clear()
    _last_non_tty_bytes.clear()

    with patch("sys.stderr.isatty", return_value=False):
        # 1. Total > 0 path
        # First print (done = 0): should print
        draw_bytes_bar(0, 100, label="dl", noun="downloaded")
        assert mock_write.call_count == 1
        last_arg = mock_write.call_args[0][0]
        assert "Downloaded 0 B / 100 B" in last_arg
        assert "\r" not in last_arg
        assert "\x1b[K" not in last_arg

        # Small update (done = 5 / 5%): should be throttled (no print)
        mock_write.reset_mock()
        draw_bytes_bar(5, 100, label="dl", noun="downloaded")
        mock_write.assert_not_called()

        # Update reaching 10% (done = 10): should print
        mock_write.reset_mock()
        draw_bytes_bar(10, 100, label="dl", noun="downloaded")
        assert mock_write.call_count == 1
        assert "Downloaded 10 B / 100 B" in mock_write.call_args[0][0]

        # Final print (done = 100): should print
        mock_write.reset_mock()
        draw_bytes_bar(100, 100, label="dl", noun="downloaded")
        assert mock_write.call_count == 1
        assert "Downloaded 100 B / 100 B" in mock_write.call_args[0][0]
        # Should clear the tracking key
        assert ("dl", "downloaded") not in _last_non_tty_pct

        # 2. Total = 0 path
        mock_write.reset_mock()
        draw_bytes_bar(0, 0, label="dl", noun="downloaded")
        assert mock_write.call_count == 1
        assert "Downloaded 0 B" in mock_write.call_args[0][0]

        # Small byte update (100 B): throttled
        mock_write.reset_mock()
        draw_bytes_bar(100, 0, label="dl", noun="downloaded")
        mock_write.assert_not_called()

        # Big byte update (11 MiB): prints
        mock_write.reset_mock()
        draw_bytes_bar(11 * 1024 * 1024, 0, label="dl", noun="downloaded")
        assert mock_write.call_count == 1
        assert "Downloaded 11.0 MiB" in mock_write.call_args[0][0]


@patch("chroot_distro.progress.progress_active", return_value=True)
@patch("chroot_distro.progress.tty_safe_for_writes", return_value=True)
@patch("sys.stderr.write")
@patch("sys.stderr.flush")
def test_draw_count_bar_non_tty(mock_flush, mock_write, mock_tty_safe, mock_active):
    from chroot_distro.progress import _last_non_tty_pct

    _last_non_tty_pct.clear()

    with patch("sys.stderr.isatty", return_value=False):
        # First print: should print
        draw_count_bar(0, 100, label="sync", unit="files")
        assert mock_write.call_count == 1
        assert "Processed 0 / 100 files" in mock_write.call_args[0][0]

        # Small update: throttled
        mock_write.reset_mock()
        draw_count_bar(1, 100, label="sync", unit="files")
        mock_write.assert_not_called()

        # Different key combo: should print
        mock_write.reset_mock()
        draw_count_bar(0, 20, label="other", unit="files")
        assert mock_write.call_count == 1


@patch("chroot_distro.progress.progress_active", return_value=True)
@patch("chroot_distro.progress.tty_safe_for_writes", return_value=True)
@patch("sys.stderr.write")
def test_clear_bar(mock_write, mock_tty_safe, mock_active):
    with patch("sys.stderr.isatty", return_value=True):
        clear_bar()
        mock_write.assert_called_once_with("\r\x1b[K")

    mock_write.reset_mock()
    with patch("sys.stderr.isatty", return_value=False):
        clear_bar()
        mock_write.assert_not_called()


@patch("chroot_distro.progress.progress_active", return_value=True)
@patch("chroot_distro.progress.tty_safe_for_writes", return_value=True)
@patch("sys.stderr.write")
def test_loading_line_non_tty(mock_write, mock_tty_safe, mock_active):
    with patch("sys.stderr.isatty", return_value=False), loading_line("Testing status") as update:
        # Should write initial message
        assert mock_write.call_count == 1
        assert "Testing status" in mock_write.call_args[0][0]

        mock_write.reset_mock()
        # Send same message, should be throttled/deduplicated
        update("Testing status")
        mock_write.assert_not_called()

        # Send different message, should print
        update("New status")
        assert mock_write.call_count == 1
        assert "New status" in mock_write.call_args[0][0]


@pytest.mark.parametrize("is_tty", [False, True])
def test_progress_escapes_labels_and_units(is_tty, capsys):
    with patch("sys.stderr.isatty", return_value=is_tty):
        draw_bytes_bar(0, label="label\x1b[2J", noun="sent\x9b")
        draw_count_bar(2, 2, label="count\x1b[2J", unit="files\u202e")

    out, err = capsys.readouterr()
    assert out == ""
    assert r"label\e[2J" in err
    assert r"\x9b" in err
    assert r"count\e[2J" in err
    assert r"files\u202e" in err
    assert not any(control in err for control in ("\x1b[2J", "\x9b", "\u202e"))


def test_loading_line_escapes_initial_and_updated_status(capsys):
    with loading_line("start\x1b[2J") as update:
        update("update\rline\u202e")

    out, err = capsys.readouterr()
    assert out == ""
    assert r"start\e[2J" in err
    assert r"update\rline\u202e" in err
    assert not any(control in err for control in ("\x1b[2J", "\r", "\u202e"))


def test_active_spinner_stops_writing_when_tty_becomes_interactive(capsys):
    prompt_seen = threading.Event()
    first_check = True

    def tty_safe():
        nonlocal first_check
        if first_check:
            first_check = False
            return True
        prompt_seen.set()
        return False

    with patch("sys.stderr.isatty", return_value=True), patch("chroot_distro.progress.tty_safe_for_writes", tty_safe):
        with loading_line("working"):
            assert prompt_seen.wait(2)

    assert capsys.readouterr() == ("", "")


def test_quiet_suppresses_progress(capsys):
    with patch("chroot_distro.progress.is_quiet", return_value=True):
        draw_bytes_bar(1, 2)
        draw_count_bar(1, 2)
        with loading_line("start") as update:
            update("updated")

    assert capsys.readouterr() == ("", "")


def test_cd_json_uses_progress_records_even_on_tty(monkeypatch, capsys):
    monkeypatch.setenv("CD_JSON", "1")
    with patch("sys.stderr.isatty", return_value=True):
        draw_bytes_bar(10, 10)
        draw_count_bar(2, 2)
        with loading_line("start") as update:
            update("done")
        clear_bar()

    out, err = capsys.readouterr()
    assert out == ""
    assert "\x1b" not in err
    records = [json.loads(line) for line in err.splitlines()]
    assert len(records) == 4
    assert all(record["schema"] == 1 and record["level"] == "progress" for record in records)
    assert records[-1]["message"].endswith("done")
