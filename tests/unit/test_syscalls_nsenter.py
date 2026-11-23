import os
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from chroot_distro.syscalls import chroot, foreground, nsenter
from chroot_distro.syscalls._constants import CLONE_NEWNS, CLONE_NEWUSER


# ── _ns_path ────────────────────────────────────────────────────────────────────
def test_ns_path_mount():
    assert nsenter._ns_path(1234, CLONE_NEWNS) == "/proc/1234/ns/mnt"


def test_ns_path_user():
    assert nsenter._ns_path(1, CLONE_NEWUSER) == "/proc/1/ns/user"


# ── check_ns_accessible ─────────────────────────────────────────────────────────
def test_check_ns_accessible_true():
    # Our own mount namespace is always openable.
    assert nsenter.check_ns_accessible(os.getpid(), CLONE_NEWNS) is True


def test_check_ns_accessible_false_for_bad_pid():
    assert nsenter.check_ns_accessible(2**30, CLONE_NEWNS) is False


# ── enter_namespaces: open failure closes fds and raises ─────────────────────────
def test_enter_namespaces_open_failure_raises():
    # PID that does not exist -> os.open raises in the collection loop.
    try:
        nsenter.enter_namespaces(2**30, CLONE_NEWNS)
    except OSError:
        pass
    else:
        raise AssertionError("expected OSError for inaccessible namespace")


# ── two-pass entry ordering: user namespace is deferred to pass 2 ────────────────
def test_enter_namespaces_defers_user_ns():
    # Mock the syscall layer so no real setns happens; assert user ns is only
    # entered in pass 2 (after the non-user namespaces).
    order = []

    def fake_setns(fd, nstype):
        order.append(nstype)

    fake_fd = 99
    with (
        patch("os.open", return_value=fake_fd),
        patch("os.close"),
        patch.object(nsenter, "py_setns", side_effect=fake_setns),
    ):
        nsenter.enter_namespaces(1, CLONE_NEWNS | CLONE_NEWUSER)

    # Mount ns entered first (pass 1), user ns last (pass 2).
    assert order[-1] == CLONE_NEWUSER
    assert CLONE_NEWNS in order


def test_namespace_launcher_relays_term_to_the_guest_and_returns_its_status():
    import select
    import signal
    import sys

    worker = """
import signal, time
signal.signal(signal.SIGTERM, lambda *_: exit(42))
print('ready', flush=True)
time.sleep(3)
raise SystemExit(35)
"""
    wrapper = f"""
import sys
from chroot_distro.syscalls import nsenter, seccomp
nsenter.enter_namespaces = lambda *args, **kwargs: None
seccomp.install_guest_filter = lambda: None
raise SystemExit(nsenter.enter_and_run_with_pty(1, {nsenter.CLONE_NEWPID}, [sys.executable, '-c', {worker!r}]))
"""
    with subprocess.Popen(
        [sys.executable, "-c", wrapper], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        start_new_session=True,
    ) as launcher:
        try:
            ready, _, _ = select.select([launcher.stdout], [], [], 3)
            assert ready and launcher.stdout.readline().strip() == b"ready"
            launcher.send_signal(signal.SIGTERM)
            assert launcher.wait(timeout=4) == 42
        finally:
            if launcher.poll() is None:
                launcher.kill()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux child subreaper")
@pytest.mark.parametrize(("join_pid", "exit_status"), [(False, 137), (True, 42)])
def test_foreground_hangup_reaps_separate_session_and_leaves_peer(join_pid, exit_status):
    import select
    import signal

    worker = f"""
import os, signal, time
signal.signal(signal.SIGHUP, {('signal.SIG_IGN' if exit_status == 137 else 'lambda *_: exit(42)')})
if os.fork() == 0:
    os.setsid()
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    print(os.getpid(), flush=True)
time.sleep(20)
"""
    wrapper = f"""
import sys
from chroot_distro.syscalls import nsenter, seccomp
nsenter.enter_namespaces = lambda *args, **kwargs: None
seccomp.install_guest_filter = lambda: None
raise SystemExit(nsenter.enter_and_run_with_pty(1, {nsenter.CLONE_NEWPID if join_pid else 0},
    [sys.executable, '-c', {worker!r}]))
"""
    with (
        subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"]) as peer,
        subprocess.Popen(
            [sys.executable, "-c", wrapper], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            start_new_session=True,
        ) as cli,
    ):
        descendant = None
        try:
            ready, _, _ = select.select([cli.stdout], [], [], 3)
            assert ready
            descendant = int(cli.stdout.readline())
            cli.send_signal(signal.SIGHUP)
            assert cli.wait(timeout=6) == exit_status
            assert not os.path.exists(f"/proc/{descendant}")
            assert peer.poll() is None
        finally:
            if descendant is not None and os.path.exists(f"/proc/{descendant}"):
                os.kill(descendant, signal.SIGKILL)
            if cli.poll() is None:
                cli.kill()
            if peer.poll() is None:
                peer.terminate()


def test_legacy_pid_scan_reaches_later_children_and_signals_only_the_waitable_pid(monkeypatch):
    import signal

    from chroot_distro.syscalls import foreground

    live_pid = 5000
    sent = []

    def waitpid(pid, options):
        assert options == foreground._WAIT
        if pid in (-1, live_pid) and not sent:
            return 0, 0
        raise ChildProcessError

    clock = iter((0.0, foreground._ESCALATE_GRACE_SECS))
    monkeypatch.setattr(foreground, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    monkeypatch.setattr(foreground, "_pid_max", lambda fd: live_pid + 1)
    monkeypatch.setattr(os, "waitpid", waitpid)
    monkeypatch.setattr(os, "kill", lambda pid, sig: sent.append((pid, sig)))

    foreground._reap_descendants(-1)

    assert sent == [(live_pid, signal.SIGKILL)]


def test_deferred_mount_namespace_is_retried_after_user_namespace():
    order = []

    def fake_setns(fd, nstype):
        order.append(nstype)
        if len(order) == 1:
            raise PermissionError("mount namespace needs its owning user namespace")

    with (
        patch("os.open", return_value=99),
        patch("os.close"),
        patch.object(nsenter, "py_setns", side_effect=fake_setns),
        patch.object(nsenter, "_regain_mapped_root"),
    ):
        nsenter.enter_namespaces(42, CLONE_NEWNS | CLONE_NEWUSER)

    assert order == [CLONE_NEWNS, CLONE_NEWUSER, CLONE_NEWNS]


def test_enter_and_run_leaves_guest_privileges_to_chroot_setup(monkeypatch):
    order = []
    monkeypatch.setattr(foreground, "run_foreground", lambda launch, **kwargs: launch(None))
    monkeypatch.setattr(nsenter, "enter_namespaces", lambda *a, **kw: order.append("setns"))
    monkeypatch.setattr(chroot, "_apply_guest_privileges", lambda **kw: order.append("privileges"))
    monkeypatch.setattr(chroot, "_try_exec", lambda *a: order.append("exec"))

    nsenter.enter_and_run_with_pty(42, CLONE_NEWNS, ["/bin/sh"], setup=lambda: order.append("setup"))

    assert order == ["setns", "setup", "exec"]
