import os
import subprocess
from unittest.mock import patch

from chroot_distro.syscalls import nsenter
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
