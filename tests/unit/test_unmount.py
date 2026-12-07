"""Stop keeps cleanup state while processes or mount namespaces survive."""

import contextlib
import errno
import os
import signal
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from chroot_distro import paths
from chroot_distro.commands import unmount
from chroot_distro.exceptions import ChrootDistroError, MountError, MountPropagationError
from chroot_distro.helpers import session, session_stop
from chroot_distro.parser import build_parser
from chroot_distro.syscalls import process


@pytest.fixture
def setup(tmp_path, monkeypatch):
    runtime = tmp_path / "runtime"
    rootfs = runtime / "containers/box/rootfs"
    rootfs.mkdir(parents=True)
    monkeypatch.setattr(paths, "IS_TERMUX", False)
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(runtime))
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(runtime / "containers"))
    outer_lock = Mock(side_effect=lambda *args, **kwargs: contextlib.nullcontext())
    monkeypatch.setattr(unmount, "ContainerLock", outer_lock)
    holder = SimpleNamespace(pid=555, do_umount=Mock())
    monkeypatch.setattr(session_stop.namespace, "get_live_holder", lambda *args, **kwargs: holder)
    monkeypatch.setattr(session_stop.namespace, "release_holder", Mock())
    monkeypatch.setattr(session_stop.mount_manager, "unmount_all", Mock())
    monkeypatch.setattr(session_stop.mount_manager, "get_active_mounts", Mock(return_value=[]))
    monkeypatch.setattr(session_stop, "IS_TERMUX", False)
    monkeypatch.setattr(session, "reap_chroot_processes", Mock(return_value=[]))
    return holder, str(rootfs), outer_lock


def command(*args):
    return unmount.command_unmount(build_parser().parse_args(["unmount", *(args or ("box",))]))


def test_unmount_shared_lock_can_stop_foreground_and_releases_holder_last(setup):
    holder, root, outer_lock = setup
    checks = []
    session.reap_chroot_processes.side_effect = lambda *a, **kw: checks.append("reap") or []
    session_stop.mount_manager.unmount_all.side_effect = lambda root, *, holder: checks.append("holder" if holder else "host")
    session_stop.namespace.release_holder.side_effect = lambda *a, **kw: checks.append("release")
    command()
    assert checks == ["reap", "holder", "host", "release"]
    outer_lock.assert_called_once_with("box", exclusive=False, command="unmount")
    assert session.reap_chroot_processes.call_args.args == ("box", holder, signal.SIGTERM, 2.0, 1.0)
    with session.lock("box") as fd:
        assert session.load_mount_state("box", fd) is None


def test_unknown_container_is_refused(setup, capsys):
    with pytest.raises(SystemExit, match="1"):
        command("unknown")
    assert "not installed" in capsys.readouterr().err


@pytest.mark.parametrize("failure", ["survivor", "mount", "holder table", "signal unavailable", "termux", "propagation"])
def test_stop_retains_cleanup_state_and_allows_retry(setup, monkeypatch, failure):
    holder, root, _ = setup
    with monkeypatch.context() as patch:
        if failure == "survivor":
            patch.setattr(session, "reap_chroot_processes", lambda *a, **kw: [919])
        elif failure == "mount":
            patch.setattr(session_stop.mount_manager, "get_active_mounts", lambda *a, **kw: [root + "/dev"])
        elif failure == "holder table":
            patch.setattr(session_stop.mount_manager, "get_active_mounts", Mock(side_effect=MountError("missing table")))
        elif failure == "signal unavailable":
            error = ChrootDistroError("descriptor-based process signaling is unavailable")
            patch.setattr(session, "reap_chroot_processes", Mock(side_effect=error))
        elif failure == "propagation":
            patch.setattr(session_stop.mount_manager, "unmount_all", Mock(side_effect=MountPropagationError("unsafe")))
        else:
            patch.setattr(session_stop, "IS_TERMUX", True)
            patch.setattr(session_stop.mount_manager, "deep_clean_container_mounts", Mock(side_effect=MountError("remote")))
        with pytest.raises((ChrootDistroError, MountError)):
            command()

    session_stop.namespace.release_holder.assert_not_called()
    with session.lock("box") as fd:
        assert session.load_mount_state("box", fd).pending
    command()
    session_stop.namespace.release_holder.assert_called_once()
    with session.lock("box") as fd:
        assert session.load_mount_state("box", fd) is None


def test_force_is_used_only_after_normal_namespace_cleanup(setup, monkeypatch):
    holder, root, _ = setup
    unmount = Mock()
    monkeypatch.setattr(session_stop.mount_manager, "safe_unmount", unmount)
    session_stop.mount_manager.get_active_mounts.side_effect = [[root + "/busy"], [], [], []]
    with session.lock("box") as fd:
        session_stop.stop("box", root, fd, force=True)
    unmount.assert_called_once_with(root + "/busy", holder=holder, rootfs=root, force=True)
    holder.do_umount.assert_not_called()


@pytest.mark.parametrize("holder_present", [False, True])
def test_force_does_not_bypass_failed_propagation_protection(setup, monkeypatch, holder_present):
    holder, root, _ = setup
    session_stop.mount_manager.unmount_all.side_effect = MountPropagationError("unsafe shared mount")
    forced = Mock()
    monkeypatch.setattr(session_stop.mount_manager, "safe_unmount", forced)
    with pytest.raises(MountPropagationError):
        session_stop._unmount(root, holder if holder_present else None, force=True)
    forced.assert_not_called()
    holder.do_umount.assert_not_called()


def test_force_retry_cannot_hide_propagation_failure(setup, monkeypatch):
    holder, root, _ = setup
    session_stop.mount_manager.unmount_all.side_effect = MountError("busy")
    session_stop.mount_manager.get_active_mounts.return_value = [root + "/busy", root + "/system"]
    guarded = Mock(side_effect=MountPropagationError("refused"))
    monkeypatch.setattr(session_stop.mount_manager, "safe_unmount", guarded)
    with pytest.raises(MountPropagationError):
        session_stop._unmount(root, holder, force=True)
    guarded.assert_called_once_with(root + "/busy", holder=holder, rootfs=root, force=True)
    holder.do_umount.assert_not_called()


def test_reap_escalation_uses_start_times_for_each_signal(tmp_path, monkeypatch):
    monkeypatch.setattr(session, "_root_identity", lambda name: contextlib.nullcontext(tmp_path.stat()))
    monkeypatch.setattr(session, "active_sessions", lambda *a, **kw: [])
    monkeypatch.setattr(session, "_chroot_processes", Mock(side_effect=[
        {101: 5, 102: 6}, {102: 6}, {},
    ]))
    monkeypatch.setattr(session, "time", SimpleNamespace(monotonic=lambda: 0, sleep=lambda _: None))
    send = Mock()
    monkeypatch.setattr(session, "_signal_chroot_process", send)
    assert session.reap_chroot_processes("box", None, signal.SIGTERM, 0, 0, state_fd=33) == []
    assert [call.args[1:] for call in send.call_args_list] == [
        (101, 5, signal.SIGTERM), (102, 6, signal.SIGTERM), (102, 6, signal.SIGKILL),
    ]


def test_reap_does_not_hide_descriptor_signal_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(session, "_root_identity", lambda name: contextlib.nullcontext(tmp_path.stat()))
    monkeypatch.setattr(session, "active_sessions", lambda *a, **kw: [])
    monkeypatch.setattr(session, "_chroot_processes", lambda *a, **kw: {101: 5})
    monkeypatch.setattr(session, "_signal_chroot_process", Mock(side_effect=OSError(errno.ENOSYS, "no pidfd")))
    with pytest.raises(ChrootDistroError, match="no pidfd"):
        session.reap_chroot_processes("box", None, signal.SIGTERM, 0, 0, state_fd=33)


@pytest.mark.skipif(sys.platform not in ("linux", "android"), reason="requires Linux procfs")
@pytest.mark.parametrize("python_wrapper", [True, False], ids=["native", "without-python-wrapper"])
def test_signal_can_stop_a_suspended_process(monkeypatch, python_wrapper):
    if not python_wrapper:
        monkeypatch.delattr(signal, "pidfd_send_signal", raising=False)
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        fd = session.open_process(child.pid)
        try:
            start = session.start_ticks(fd)
            try:
                process.send_signal(fd, 0)
            except OSError as exc:
                if exc.errno == errno.ENOSYS:
                    pytest.skip("kernel lacks descriptor-based signals")
                raise
        finally:
            os.close(fd)
        os.kill(child.pid, signal.SIGSTOP)
        _, status = os.waitpid(child.pid, os.WUNTRACED)
        assert os.WIFSTOPPED(status)
        session._signal_chroot_process(os.stat("/"), child.pid, start, signal.SIGKILL, tracked=False)
        assert child.wait(timeout=5) == -signal.SIGKILL
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)


def test_termux_mount_alias_requires_the_container_root_inode(tmp_path):
    marker = "/chroot-distro/containers/box/rootfs"
    root = tmp_path / ("termux" + marker)
    unrelated = tmp_path / ("other" + marker)
    root.mkdir(parents=True)
    unrelated.mkdir(parents=True)
    lines = [f"dev {path}/proc proc rw 0 0" for path in (unrelated, root)]
    assert session_stop.mount_manager._mount_aliases(lines, marker, root.stat()) == [(str(root), str(root / "proc"))]
