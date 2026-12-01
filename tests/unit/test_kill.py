"""Kill disambiguates names, authenticates PID targets twice and validates signals."""

import contextlib
import signal
from unittest.mock import Mock

import pytest

from chroot_distro.commands import kill
from chroot_distro.commands.login import env
from chroot_distro.exceptions import ChrootDistroError, InvalidNameError, LockConflictError
from chroot_distro.parser import build_parser


def args(*values):
    return build_parser().parse_args(["kill", *values])


@pytest.fixture
def target(monkeypatch):
    record = {"pid": 123, "pid_start": 8, "container": "guest"}
    installed = {"guest", "123", "999", "box"}
    launches = Mock()
    monkeypatch.setattr(kill, "active_sessions", lambda *args, **kwargs: [record])
    monkeypatch.setattr(kill, "installed_containers", lambda: sorted(installed))
    monkeypatch.setattr(kill, "container_is_installed", installed.__contains__)
    monkeypatch.setattr(kill, "ContainerLock", Mock(side_effect=lambda *a, **kw: contextlib.nullcontext()))
    monkeypatch.setattr(kill, "container_rootfs", lambda name: f"/root/{name}")
    monkeypatch.setattr(kill, "_read_stop_signal", lambda name: signal.SIGTERM)
    monkeypatch.setattr(kill.session, "lock", lambda name: contextlib.nullcontext(500))
    monkeypatch.setattr(kill.session_stop, "stop", launches)
    monkeypatch.setattr(kill.namespace, "get_live_holder", lambda *a, **kw: None)
    monkeypatch.setattr(kill.session, "get_active_chroot_processes", lambda *a, **kw: {})
    return launches, record


@pytest.mark.parametrize("values, expected", [
    (["123"], "guest"), (["--name", "123"], "123"), (["999"], "999"), (["box"], "box"),
])
def test_resolve_pid_and_numeric_names(target, values, expected):
    stop, _ = target
    kill.command_kill(args(*values))
    stop.assert_called_once_with(expected, f"/root/{expected}", 500, stop_signal=signal.SIGTERM, force=True)
    kill.ContainerLock.assert_called_once_with(expected, exclusive=False, command="kill")


def test_orphan_pid_is_resolved_by_verified_root(target, monkeypatch):
    stop, _ = target
    monkeypatch.setattr(kill.session, "get_active_chroot_processes", lambda name, **kw: {321: 11} if name == "box" else {})
    kill.command_kill(args("321"))
    assert stop.call_args.args[0] == "box"


@pytest.mark.parametrize("target_name,error", [
    ("²", InvalidNameError), ("１２３", InvalidNameError), ("9" * 10000, ChrootDistroError),
])
def test_malformed_targets_fail_normally(target, target_name, error):
    stop, _ = target
    with pytest.raises(error):
        kill.command_kill(args(target_name))
    stop.assert_not_called()


def test_unregistered_host_pid_is_refused(target, capsys):
    stop, _ = target
    with pytest.raises(SystemExit, match="1"):
        kill.command_kill(args("444"))
    assert "No running container found with PID 444" in capsys.readouterr().err
    stop.assert_not_called()


@pytest.mark.parametrize("after_lock", [None, 5])
def test_recheck_pid_start_under_lifecycle_lock(target, monkeypatch, after_lock):
    stop, record = target

    @contextlib.contextmanager
    def lock(name):
        assert name == "guest"
        if after_lock is None:
            record["pid"] = 124
        else:
            record["pid_start"] = after_lock
        yield 33

    monkeypatch.setattr(kill.session, "lock", lock)
    with pytest.raises(ChrootDistroError, match="exited or changed"):
        kill.command_kill(args("123"))
    stop.assert_not_called()


def test_stop_does_not_bypass_conflicting_container_mutator(target):
    stop, _ = target
    kill.ContainerLock.side_effect = LockConflictError("exclusive backup")
    with pytest.raises(LockConflictError, match="exclusive backup"):
        kill.command_kill(args("box"))
    stop.assert_not_called()


@pytest.mark.parametrize("value, expected", [
    ("SIGUSR1", signal.SIGUSR1), ("9", signal.SIGKILL), ("SIG_DFL", signal.SIGTERM),
    ("0", signal.SIGTERM), ("999", signal.SIGTERM), ("²", signal.SIGTERM),
    ("9" * 10000, signal.SIGTERM), (True, signal.SIGTERM), ([], signal.SIGTERM),
])
def test_image_stop_signal(value, expected, monkeypatch):
    monkeypatch.setattr(env, "read_runtime_manifest", lambda *args: ({}, {"StopSignal": value}))
    assert kill._read_stop_signal("box") == expected


def test_invalid_manifest_uses_sigterm(monkeypatch):
    def fail(*args):
        raise ChrootDistroError("bad config")

    monkeypatch.setattr(env, "read_runtime_manifest", fail)
    assert kill._read_stop_signal("box") == signal.SIGTERM
