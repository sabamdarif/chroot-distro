"""The ps command renders authenticated registry records and procfs fallbacks."""

import json
from types import SimpleNamespace

import pytest

from chroot_distro.commands import ps


@pytest.fixture(autouse=True)
def discovery(monkeypatch):
    records = []
    untracked = {}
    monkeypatch.setattr(ps, "active_sessions", lambda: records)
    monkeypatch.setattr(ps, "containers_with_active_pids", lambda: untracked)
    return records, untracked


def record(pid=424242, container="ubuntu", **values):
    return {
        "pid": pid, "pid_start": 10, "container": container, "kind": "run", "command": ["sh"],
        "start_time": 1.0, "user": "root", "isolated": False, "minimal": False, "detached": False, **values,
    }


def test_command_ps_quiet_empty(capsys):
    ps.command_ps(SimpleNamespace(quiet=True))
    assert capsys.readouterr().out == ""


def test_command_ps_quiet_lists_tracked_and_untracked_pids(discovery, capsys):
    records, orphans = discovery
    records.extend([record(123, "a"), record(321, "b")])
    orphans["third"] = [777]
    ps.command_ps(SimpleNamespace(quiet=True))
    assert capsys.readouterr().out.splitlines() == ["123", "321", "777"]


def test_command_ps_table_contains_detached_session(discovery, capsys):
    records, _ = discovery
    records.append(record(user="guest", command=["nginx"], detached=True))
    ps.command_ps(SimpleNamespace())
    output = capsys.readouterr().err
    for value in ("424242", "ubuntu", "guest", "nginx", "run*", "* detached session"):
        assert value in output


def test_command_ps_table_empty(capsys):
    ps.command_ps(SimpleNamespace())
    assert "No active sessions" in capsys.readouterr().err


def test_command_ps_escapes_cells_and_preserves_json(discovery, capsys):
    records, _ = discovery
    bad = "guest\x1b[2J\ntext"
    records.append(record(user=bad, command=["echo", bad], detached=True))
    ps.command_ps(SimpleNamespace())
    output = capsys.readouterr().err
    assert "\x1b[2J" not in output
    assert "guest\\e[2J\\ntext" in output
    ps.command_ps(SimpleNamespace(json=True))
    payload = json.loads(capsys.readouterr().out)
    stored, = payload["sessions"]
    assert stored["user"] == bad
    assert stored["command"] == ["echo", bad]
    assert stored["detached"] is True
    assert stored["start_time"] == 1.0
    assert stored["uptime_seconds"] > 0
    assert "pid_start" not in stored


def test_command_ps_handles_reparenting_and_keeps_another_root(discovery, capsys):
    records, orphans = discovery
    records.append(record(777, "ubuntu", kind="login"))
    orphans.update({"ubuntu": [876, 877], "other": [975, 976]})
    ps.command_ps(SimpleNamespace(json=True))
    document = json.loads(capsys.readouterr().out)
    assert document["untracked"] == [{"container": "other", "pids": [975, 976]}]


@pytest.mark.parametrize("same_start", [False, True])
def test_ps_checks_pid_identity_before_suppressing_a_fallback_row(discovery, monkeypatch, capsys, same_start):
    records, orphans = discovery
    records.append(record(123, "ubuntu"))
    orphans["other"] = [123]
    monkeypatch.setattr(ps, "matches_process", lambda pid, start: same_start and (pid, start) == (123, 10))
    ps.command_ps(SimpleNamespace(json=True))
    rows = json.loads(capsys.readouterr().out)["untracked"]
    assert rows == ([] if same_start else [{"container": "other", "pids": [123]}])


@pytest.mark.parametrize("seconds, expected", [(0, "0m00s"), (45, "0m45s"), (3660, "1h01m"), (176400, "2d01h")])
def test_fmt_uptime(seconds, expected):
    assert ps._fmt_uptime(seconds) == expected


def test_fmt_command_preserves_guest_arguments():
    assert ps._fmt_command(["sh", "a b"]) == "sh 'a b'"
