import os
import select
import signal
import sys
import time
from unittest.mock import Mock, patch

import pytest

from chroot_distro.syscalls import unshare
from chroot_distro.syscalls._constants import CLONE_NEWNS


@pytest.mark.skipif(sys.platform != "linux", reason="Linux descriptor sweep")
@pytest.mark.parametrize("proc_fallback", [False, True])
def test_parked_holder_closes_host_descriptors_before_chroot(tmp_path, monkeypatch, proc_fallback):
    import fcntl

    from chroot_distro.syscalls import chroot

    directory_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            high_fd = fcntl.fcntl(directory_fd, fcntl.F_DUPFD, 2048)
        except OSError:
            pytest.skip("descriptor limit does not permit a high descriptor")
    finally:
        os.close(directory_fd)
    ready_r, ready_w = os.pipe()
    steps = []
    monkeypatch.setattr(unshare, "libc_mount", lambda *args: None)
    if proc_fallback:
        monkeypatch.setattr(chroot, "_close_range_available", lambda: False)

    def enter(root):
        assert not steps
        with pytest.raises(OSError):
            os.fstat(high_fd)
        steps.append("chroot")

    monkeypatch.setattr(unshare.os, "chroot", enter)
    monkeypatch.setattr(unshare.os, "chdir", lambda path: steps.append("chdir"))
    monkeypatch.setattr(unshare.signal, "pause", lambda: os._exit(0 if steps == ["chroot", "chdir"] else 2))
    pid = os.fork()
    if pid == 0:
        try:
            unshare._run_holder(ready_w, "/guest")
        except BaseException:
            os._exit(3)
    os.close(ready_w)
    reaped = False
    try:
        assert select.select([ready_r], [], [], 3)[0]
        assert os.read(ready_r, 1) == b"K"
        _, status = os.waitpid(pid, 0)
        reaped = True
        assert os.waitstatus_to_exitcode(status) == 0
    finally:
        os.close(ready_r)
        os.close(high_fd)
        if not reaped:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass


# ── probe_namespace_support: aggregates supported bits from child exit codes ──────
def test_probe_namespace_support_reports_supported():
    # Fork returns a fake child pid; waitpid reports exit 0 (supported).
    with (
        patch("os.fork", return_value=1234),
        patch("os.waitpid", return_value=(1234, 0)),
        patch("os.WIFEXITED", return_value=True),
        patch("os.WEXITSTATUS", return_value=0),
    ):
        supported = unshare.probe_namespace_support(CLONE_NEWNS)
    assert supported == CLONE_NEWNS


def test_probe_namespace_support_reports_unsupported():
    with (
        patch("os.fork", return_value=1234),
        patch("os.waitpid", return_value=(1234, 256)),
        patch("os.WIFEXITED", return_value=True),
        patch("os.WEXITSTATUS", return_value=1),
    ):
        supported = unshare.probe_namespace_support(CLONE_NEWNS)
    assert supported == 0


# ── _default_id_map: identity map to caller uid/gid ───────────────────────────────
def test_default_id_map():
    uid_map, gid_map = unshare._default_id_map()
    assert uid_map == f"0 {os.getuid()} 1\n"
    assert gid_map == f"0 {os.getgid()} 1\n"


# ── _write_id_mappings: unprivileged writes setgroups deny then uid/gid ───────────
def test_write_id_mappings_unprivileged(tmp_path, monkeypatch):
    writes = {}

    class FakeFile:
        def __init__(self, name):
            self.name = name

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def write(self, data):
            writes[self.name] = data

    def fake_open(path, mode="r", *a, **k):
        return FakeFile(path)

    monkeypatch.setattr(unshare.os, "getuid", lambda: 1000)
    with patch("builtins.open", side_effect=fake_open):
        unshare._write_id_mappings(999, ("0 100000 65536\n", "0 100000 65536\n"))

    assert writes["/proc/999/setgroups"] == "deny"
    assert writes["/proc/999/uid_map"] == "0 100000 65536\n"
    assert writes["/proc/999/gid_map"] == "0 100000 65536\n"


def test_write_id_mappings_privileged_skips_setgroups(monkeypatch):
    writes = {}

    class FakeFile:
        def __init__(self, name):
            self.name = name

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def write(self, data):
            writes[self.name] = data

    monkeypatch.setattr(unshare.os, "getuid", lambda: 0)
    with patch("builtins.open", side_effect=lambda p, *a, **k: FakeFile(p)):
        unshare._write_id_mappings(999, ("0 0 1\n", "0 0 1\n"))

    # Root parent leaves setgroups at allow (never written).
    assert "/proc/999/setgroups" not in writes
    assert writes["/proc/999/uid_map"] == "0 0 1\n"


# ── the sleeping holder as PID 1: reap and exit on SIGTERM ────────────────────────
def test_reap_children_drains_zombie():
    # A child that exits and is never waited for stays as a zombie until the
    # SIGCHLD handler drains it.
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    # Wait for the child to die without reaping it.
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            with open(f"/proc/{pid}/stat") as fh:
                state = fh.read().split()[2]
            if state == "Z":
                break
        except OSError:
            break
        time.sleep(0.01)
    unshare._reap_children()
    # A reaped pid leaves /proc entirely.
    with pytest.raises(FileNotFoundError):
        os.stat(f"/proc/{pid}/stat")


def test_reap_children_without_children_returns():
    unshare._reap_children()  # ChildProcessError path: must not raise


def test_holder_installs_reaping_and_exits_on_sigterm():
    # The parked holder must die on SIGTERM (a bare PID 1 ignores it).
    pid = os.fork()
    if pid == 0:
        unshare._install_holder_signals()
        try:
            while True:
                signal.pause()
        except BaseException:
            pass
        os._exit(0)

    time.sleep(0.2)
    os.kill(pid, signal.SIGTERM)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status)
    assert os.WEXITSTATUS(status) == 0


# ── Tier B: the idmap handshake between parent and holder ────────────────────────
def test_stack_idmapped_rootfs_attaches_the_detached_clone(monkeypatch):
    from chroot_distro.syscalls import idmap

    move_mount = Mock()
    monkeypatch.setattr(idmap, "move_mount", move_mount)
    unshare._stack_idmapped_rootfs(8, "/tmp/rootfs")
    move_mount.assert_called_once_with(8, "", -100, "/tmp/rootfs", idmap.MOVE_MOUNT_F_EMPTY_PATH)


def test_apply_idmap_to_clone_sets_idmap(monkeypatch):
    import chroot_distro.syscalls.idmap as idmap

    seen = {}
    monkeypatch.setattr(unshare.os, "open", lambda p, f: 33)
    monkeypatch.setattr(unshare.os, "close", lambda fd: seen.setdefault("close", []).append(fd))
    monkeypatch.setattr(
        idmap, "mount_setattr", lambda fd, path, flags, attr: seen.update(fd=fd, path=path, flags=flags, attr=attr)
    )
    unshare._apply_idmap_to_clone(11, 4242)
    assert seen["fd"] == 11 and seen["path"] == "" and seen["flags"] == idmap.AT_EMPTY_PATH
    assert seen["attr"].attr_set == idmap.MOUNT_ATTR_IDMAP
    assert seen["attr"].userns_fd == 33
    assert 33 in seen["close"]


def test_apply_idmap_to_clone_propagates_oserror(monkeypatch):
    import chroot_distro.syscalls.idmap as idmap

    monkeypatch.setattr(unshare.os, "open", lambda p, f: 33)
    monkeypatch.setattr(unshare.os, "close", lambda fd: None)

    def boom(fd, path, flags, attr):
        raise OSError(1, "permitted")

    monkeypatch.setattr(idmap, "mount_setattr", boom)
    with pytest.raises(OSError):
        unshare._apply_idmap_to_clone(11, 4242)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux process and signal handling")
@pytest.mark.parametrize("flags", [CLONE_NEWNS, CLONE_NEWNS | unshare.CLONE_NEWPID])
def test_holder_readiness_pins_pid_and_control_pipe_stops_it(tmp_path, monkeypatch, flags):
    from chroot_distro.helpers import holder_state

    fifo = tmp_path / "control"
    os.mkfifo(fifo)
    control = os.open(fifo, os.O_RDWR)
    monkeypatch.setattr(unshare, "py_unshare", lambda flags: None)
    monkeypatch.setattr(unshare, "libc_mount", lambda *args: None)
    verified = []

    def on_ready(pid):
        fd = holder_state.open_process(pid)
        try:
            verified.append((pid, holder_state.start_ticks(fd)))
        finally:
            os.close(fd)

    pids = None
    waited = False
    try:
        pids = unshare.create_holder_process(flags, control_fd=control, on_ready=on_ready)
        assert verified[0][0] == pids.holder
        assert (pids.holder == pids.launcher) == (not flags & unshare.CLONE_NEWPID)
        os.write(control, b"Q")
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            pid, status = os.waitpid(pids.launcher, os.WNOHANG)
            if pid:
                waited = True
                assert os.waitstatus_to_exitcode(status) == 0
                return
            time.sleep(0.01)
        pytest.fail("holder did not exit after receiving the stop byte")
    finally:
        os.close(control)
        if pids is not None and not waited:
            unshare._cancel_launcher(pids.launcher)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux process and signal handling")
@pytest.mark.parametrize("failure", [OSError("mapping denied"), KeyboardInterrupt()])
def test_interrupted_mapping_never_acknowledges_startup(monkeypatch, failure):
    monkeypatch.setattr(unshare, "py_unshare", lambda flags: None)
    monkeypatch.setattr(unshare, "libc_mount", lambda *args: None)
    launcher = []

    def refuse(pid, id_map):
        launcher.append(pid)
        raise failure

    ready = Mock()
    monkeypatch.setattr(unshare, "_write_id_mappings", refuse)
    with pytest.raises(type(failure)) as raised:
        unshare.create_holder_process(CLONE_NEWNS | unshare.CLONE_NEWUSER, on_ready=ready)
    assert raised.value is failure
    ready.assert_not_called()
    with pytest.raises(ChildProcessError):
        os.waitpid(launcher[0], os.WNOHANG)
