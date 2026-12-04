# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""The `--json` envelope, held to one shape for every command that has the flag.

Each command builds its own payload, so the only thing keeping them consistent is
the envelope `message.emit_json` adds. These tests read the document each command
writes to stdout and say that every one of them carries `schema` and names
itself, which is what lets a consumer check one key before reading the rest.
"""

import contextlib
import json
import logging
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from chroot_distro import cli
from chroot_distro.commands import diff as diff_mod
from chroot_distro.commands import info as info_mod
from chroot_distro.commands import list_cmd
from chroot_distro.commands import ps as ps_mod
from chroot_distro.message import JSON_SCHEMA_VERSION, StdoutError, report_cli_error


def _run_list(args=None):
    with (
        patch.object(list_cmd, "_iter_container_names", return_value=(["a"], ["partial"])),
        patch.object(list_cmd, "_container_row", return_value=list_cmd._ContainerRow("a", "1 B", "x", "idle")),
    ):
        list_cmd.command_list(args or SimpleNamespace(quiet=False, verbose=False, json=True))


def _run_ps(args=None):
    with (
        patch.object(ps_mod, "active_sessions", return_value=[{
            "pid": 42, "pid_start": 0, "container": "a", "kind": "run", "detached": True,
            "start_time": 100.0, "command": ["echo", "line\x1b[2J\n"],
        }]),
        patch.object(ps_mod, "containers_with_active_pids", return_value={"b": [43]}),
        patch.object(ps_mod.time, "time", return_value=110.0),
    ):
        ps_mod.command_ps(args or SimpleNamespace(quiet=False, json=True))


def _run_info(args=None):
    with (
        patch.object(info_mod, "get_device_cpu_arch", return_value="aarch64"),
        patch.object(info_mod, "_gather_program_info", return_value={"program": "x"}),
        patch.object(info_mod, "_gather_host_info", return_value=info_mod._HostInfo("Linux", [])),
        patch.object(info_mod, "_gather_images", return_value=[]),
        patch.object(info_mod, "_gather_capabilities", return_value=[]),
        patch.object(info_mod, "_gather_kernel_support", return_value=[]),
        patch.object(info_mod, "supports_32bit", return_value=True),
    ):
        info_mod.command_info(args or MagicMock(json=True))


def _run_diff(args=None):
    @contextlib.contextmanager
    def _noop(*_a, **_k):
        yield

    with (
        patch.object(diff_mod, "_container_state_at", return_value="installed"),
        patch.object(diff_mod, "ContainerLock", _noop),
        patch.object(diff_mod, "open_container_dir", return_value=73),
        patch.object(diff_mod.os, "close"),
        patch.object(diff_mod, "_load_layer_digests", return_value=(["sha256:abc"], {})),
        patch.object(diff_mod, "cached_baseline_from_layers", return_value={}),
        patch.object(diff_mod, "snapshot_live", return_value=({}, set())),
        patch.object(diff_mod, "diff_snapshots", return_value=(["path\x1b[2J\n"], [], [])),
    ):
        diff_mod.command_diff(args or SimpleNamespace(container_name="demo", json=True))


_RUNNERS = {
    "list": _run_list,
    "ps": _run_ps,
    "info": _run_info,
    "diff": _run_diff,
}


@pytest.mark.parametrize("command", sorted(_RUNNERS))
def test_every_document_carries_the_envelope(command, capsys):
    _RUNNERS[command]()
    out = capsys.readouterr().out
    document = json.loads(out)
    assert document["schema"] == JSON_SCHEMA_VERSION
    assert document["command"] == command
    assert "\x1b" not in out, "a JSON document must not carry colour escapes"


@pytest.mark.parametrize("command", sorted(_RUNNERS))
def test_the_document_is_one_line(command, capsys):
    # A consumer may read a stream of these, so one document is one line.
    _RUNNERS[command]()
    assert capsys.readouterr().out.count("\n") == 1


def test_error_document_shares_the_envelope(capsys):
    from chroot_distro.message import emit_json_error

    emit_json_error("diff", "container 'x' is not installed.")
    document = json.loads(capsys.readouterr().out)
    assert document == {
        "schema": JSON_SCHEMA_VERSION,
        "command": "diff",
        "error": "container 'x' is not installed.",
    }


def test_reporting_fields_keep_their_types_and_untrusted_text(capsys):
    _run_list()
    listed = json.loads(capsys.readouterr().out)
    row, = listed["containers"]
    assert type(row["size_bytes"]) is int
    assert row["in_use"] is False
    assert row["image_ref"] is None
    assert row["ports"] == []
    assert listed["incomplete"] == ["partial"]

    _run_ps()
    running = json.loads(capsys.readouterr().out)
    session, = running["sessions"]
    assert session["detached"] is True
    assert session["kind"] == "run"
    assert session["uptime_seconds"] == 10.0
    assert session["command"] == ["echo", "line\x1b[2J\n"]
    assert running["untracked"] == [{"container": "b", "pids": [43]}]

    _run_diff()
    out, err = capsys.readouterr()
    diff = json.loads(out)
    assert diff["added"] == ["/path\x1b[2J\n"]
    assert diff["modified"] == diff["deleted"] == []
    assert "Scanning container filesystem" in err

    _run_info()
    info = json.loads(capsys.readouterr().out)
    assert all(info[key] == [] for key in ("capabilities", "kernel", "containers", "analysis"))
    assert isinstance(info["host"], dict)
    assert type(info["running"]) is int and info["running"] == 0


@pytest.mark.parametrize("missing_stdout", [False, True])
def test_error_diagnostic_is_escaped_with_or_without_stdout(missing_stdout, capsys):
    text = "input\x1b[2J\nend\u202e"
    if missing_stdout:
        with patch("sys.stdout", None), pytest.raises(StdoutError):
            report_cli_error(text, "list")
    else:
        report_cli_error(text, "list")

    out, err = capsys.readouterr()
    assert err.strip() == r"Error: input\e[2J\nend\u202e"
    if missing_stdout:
        assert out == ""
    else:
        assert json.loads(out) == {"schema": JSON_SCHEMA_VERSION, "command": "list", "error": text}


def test_emit_json_does_not_pass_through_the_tty_gate(capsys):
    # `msg` is suppressed while another process holds the tty; machine output
    # is the command's own result and must still be written.
    from chroot_distro.message import emit_json

    with patch("chroot_distro.message.tty_safe_for_writes", return_value=False):
        emit_json("list", {"containers": []})
    assert json.loads(capsys.readouterr().out)["containers"] == []


@pytest.mark.parametrize("command", sorted(_RUNNERS))
def test_cd_json_selects_the_existing_reporting_schema(command, monkeypatch, capsys):
    monkeypatch.setenv("CD_JSON", "1")
    monkeypatch.setattr(cli, "_ensure_root_user", lambda _args: None)
    monkeypatch.setattr("chroot_distro.locking.cache_activity", lambda **_kwargs: contextlib.nullcontext())
    monkeypatch.setitem(cli._COMMAND_HANDLERS, command, _RUNNERS[command])
    arguments = [command, "demo"] if command == "diff" else [command]
    monkeypatch.setattr(sys, "argv", ["chroot-distro", *arguments])

    cli.main()

    out, err = capsys.readouterr()
    document = json.loads(out)
    assert document["schema"] == JSON_SCHEMA_VERSION and document["command"] == command
    assert all(json.loads(line)["level"] == "progress" for line in err.splitlines())


@pytest.mark.parametrize(
    ("command", "key", "expected"), [("list", "names", ["a"]), ("ps", "pids", [42, 43])],
)
def test_cd_json_quiet_results(command, key, expected, monkeypatch, capsys):
    monkeypatch.setenv("CD_JSON", "1")
    monkeypatch.setattr("chroot_distro.message._quiet", False)
    monkeypatch.setattr(cli, "_ensure_root_user", lambda _args: None)
    monkeypatch.setitem(cli._COMMAND_HANDLERS, command, _RUNNERS[command])
    monkeypatch.setattr(sys, "argv", ["chroot-distro", command, "--quiet"])

    cli.main()

    out, err = capsys.readouterr()
    assert json.loads(out) == {"schema": JSON_SCHEMA_VERSION, "command": command, key: expected}
    assert err == ""


@pytest.mark.parametrize(
    ("arguments", "command"), [("ps --quiet=yes", "ps"), ("diff", "diff"), ("copy", None)],
)
def test_cd_json_validation_and_parser_errors(arguments, command, monkeypatch, capsys):
    monkeypatch.setenv("CD_JSON", "1")
    monkeypatch.setattr(sys, "argv", ["chroot-distro", *arguments.split()])
    with pytest.raises(SystemExit) as caught:
        cli.main()

    assert caught.value.code == 1
    out, err = capsys.readouterr()
    first, *_ = [json.loads(line) for line in err.splitlines()]
    assert first["level"] == "error"
    if command is None:
        assert out == ""
    else:
        assert json.loads(out) == {"schema": JSON_SCHEMA_VERSION, "command": command, "error": first["message"]}


def test_cd_json_encodes_package_logging_through_cli(monkeypatch, capsys):
    monkeypatch.setenv("CD_JSON", "1")
    monkeypatch.setattr(sys, "argv", ["chroot-distro", "search", "demo"])
    logger = logging.getLogger("chroot_distro.commands.search")
    monkeypatch.setitem(cli._COMMAND_HANDLERS, "search", lambda _args: logger.warning("bad\x1b[2J\ninput"))

    cli.main()

    out, err = capsys.readouterr()
    assert out == ""
    assert json.loads(err) == {"schema": JSON_SCHEMA_VERSION, "level": "warning", "message": "bad\x1b[2J\ninput"}


def test_cd_json_version_help_and_replay(monkeypatch, capsys):
    monkeypatch.setenv("CD_JSON", "1")
    monkeypatch.setattr(sys, "argv", ["chroot-distro", "--version"])
    with pytest.raises(SystemExit) as caught:
        cli.main()
    assert caught.value.code == 0
    out, err = capsys.readouterr()
    assert json.loads(out)["command"] == "version" and err == ""

    monkeypatch.setattr(sys, "argv", ["chroot-distro", "help", "list"])
    cli.main()
    out, err = capsys.readouterr()
    assert out == ""
    assert all(json.loads(line)["level"] == "text" for line in err.splitlines())
    assert "chroot-distro list" in err

    monkeypatch.setattr(sys, "argv", ["chroot-distro", "run", "demo", "--get-chroot-cmd", "--", "echo", "one two"])
    monkeypatch.setattr("chroot_distro.elevate.get_reexec_argv", lambda: sys.argv)
    cli.main()
    out, err = capsys.readouterr()
    replay = json.loads(out)
    assert replay["argv"] == ["chroot-distro", "run", "demo", "--", "echo", "one two"]
    assert replay["shell_command"].endswith("echo 'one two'") and err == ""
