"""Publication and PID identity for the protected session registry."""

import contextlib
import fcntl
import json
import os
import signal
import stat
import sys
import uuid

import pytest

from chroot_distro import paths
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.helpers import holder_state, session, session_registry as registry
from chroot_distro.syscalls import chroot
from chroot_distro.syscalls.chroot import spawn_detached

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="requires Linux procfs")


@pytest.fixture
def data_store(tmp_path, monkeypatch):
    runtime = tmp_path / "runtime"
    monkeypatch.setattr(paths, "IS_TERMUX", False)
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(runtime))
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(runtime / "containers"))
    (runtime / "containers/box/rootfs").mkdir(parents=True)
    return runtime


def register(state_fd, *, pid=None, detached=False, command=None):
    return registry.register_session(
        container="box", state_fd=state_fd, generation="a" * 32, pid=pid if pid is not None else os.getpid(),
        kind="run", command_argv=command or ["sh"], user="root", detached=detached,
    )


def test_register_list_close_and_idempotent_delete(data_store, protected_runtime):
    with session.lock("box") as fd:
        handle = register(fd)
    record, = registry.active_sessions()
    assert record["pid"] == os.getpid()
    assert record["container"] == "box"
    assert record["pid_start"] == registry._process_start(os.getpid())
    assert stat.S_IMODE((protected_runtime / handle.filename).stat().st_mode) == 0o600
    handle.close()
    handle.close()
    assert registry.active_sessions() == []


def test_guest_visible_registry_is_never_authority(data_store):
    old = data_store / "sessions" / f"{os.getpid()}.json"
    old.parent.mkdir()
    old.write_text(json.dumps({"container": "../host", "pid": os.getpid(), "start_time": 1}))
    with old.open() as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert registry.active_sessions() == []
    assert old.exists()


@pytest.mark.parametrize("changed", ["start", "boot"])
def test_reused_pid_and_old_boot_are_not_live(data_store, protected_runtime, changed):
    with session.lock("box") as fd:
        handle = register(fd, detached=True)
        path = protected_runtime / handle.filename
        data = json.loads(path.read_text())
        data.update({"boot": "old"} if changed == "boot" else {"pid_start": data["pid_start"] + 1})
        path.write_text(json.dumps(data))
        assert registry.active_sessions() == []
        assert path.exists()
        assert registry.active_sessions("box", state_fd=fd, prune=True) == []
        assert not path.exists()


def test_a_live_foreground_owner_keeps_the_reservation_while_exiting(data_store, protected_runtime):
    with session.lock("box") as fd:
        handle = register(fd)
        path = protected_runtime / handle.filename
        data = json.loads(path.read_text())
        data["pid_start"] += 1
        path.write_text(json.dumps(data))
        assert registry.active_sessions() == []
        assert len(session.live_sessions("box", fd, session.MountState("a" * 32, None, {}))) == 1


@pytest.mark.parametrize("entry", ["symlink", "hardlink", "fifo", "directory"])
def test_unsafe_protected_records_are_rejected(data_store, protected_runtime, tmp_path, entry, make_hardlink):
    with session.lock("box"):
        path = protected_runtime / (registry._prefix("box") + uuid.uuid4().hex + ".json")
        victim = tmp_path / "victim"
        victim.write_text("KEEP")
        if entry == "symlink":
            path.symlink_to(victim)
        elif entry == "hardlink":
            make_hardlink(victim, path)
        elif entry == "fifo":
            os.mkfifo(path)
        else:
            path.mkdir()
        with pytest.raises(ChrootDistroError, match="Cannot verify session"):
            registry.active_sessions()
        assert victim.read_text() == "KEEP"


@pytest.mark.parametrize("changed", [
    {"container": "../../host"}, {"pid": True}, {"pid": 0}, {"start_time": float("inf")},
    {"command": [True]}, {"detached": 1},
])
def test_record_shape_is_checked_before_output(data_store, protected_runtime, changed):
    with session.lock("box") as fd:
        handle = register(fd)
        path = protected_runtime / handle.filename
        data = json.loads(path.read_text())
        path.write_text(json.dumps({**data, **changed}))
        with pytest.raises(ChrootDistroError, match="invalid session record"):
            registry.active_sessions()


@pytest.mark.parametrize("operation", ["link", "fsync"])
@pytest.mark.parametrize("error", [OSError, KeyboardInterrupt])
def test_failed_publication_closes_all_descriptors(data_store, protected_runtime, monkeypatch, operation, error):
    with session.lock("box") as fd:
        before = set(os.listdir("/proc/self/fd"))

        def fail(*args, **kwargs):
            raise error("publication failed")

        with monkeypatch.context() as patcher:
            patcher.setattr(os, operation, fail)
            expected = KeyboardInterrupt if error is KeyboardInterrupt else ChrootDistroError
            with pytest.raises(expected, match="publication failed"):
                register(fd)
        assert not list(protected_runtime.glob("*.tmp"))
        assert registry.active_sessions() == []
        assert set(os.listdir("/proc/self/fd")) == before


def test_a_held_record_stays_readable_when_size_limit_rejects_new_registration(data_store, protected_runtime, monkeypatch):
    monkeypatch.setattr(registry.time, "time", lambda: 1.0)
    with session.lock("box") as fd:
        first = register(fd, command=["☃"])
        size = (protected_runtime / first.filename).stat().st_size
        command = "☃" + "x" * (registry._RECORD_LIMIT - size)
        first.close()
        handle = register(fd, command=[command])
        assert (protected_runtime / handle.filename).stat().st_size == registry._RECORD_LIMIT
        with pytest.raises(ChrootDistroError, match="size limit"):
            register(fd, command=[command + "x"])
        assert registry.active_sessions()[0]["command"] == [command]


def test_real_detached_exit_updates_registry_without_guest_registry_fd(data_store, tmp_path):
    output = tmp_path / "out"
    gate = tmp_path / "finish"
    program = (
        "import os, sys, time\n"
        "print(os.getpid(), sorted(os.listdir('/proc/self/fd')), flush=True)\n"
        "while not os.path.exists(sys.argv[1]): time.sleep(.01)"
    )
    with session.lock("box") as fd, output.open("wb") as stream, open(os.devnull) as stdin:
        pid = spawn_detached(
            [sys.executable, "-c", program, str(gate)],
            stdin_fd=stdin.fileno(), stdout_fd=stream.fileno(), stderr_fd=stream.fileno(),
            on_ready=lambda pid: register(fd, pid=pid, detached=True),
        )
    try:
        assert registry.active_sessions()[0]["pid"] == pid
        gate.touch()
        assert os.waitpid(pid, 0)[1] == 0
        assert output.read_text().strip() == f"{pid} ['0', '1', '2', '3']"
        assert registry.active_sessions() == []
        with session.lock("box") as fd:
            assert registry.active_sessions("box", state_fd=fd, prune=True) == []
    finally:
        with contextlib.suppress(ChildProcessError):
            if os.waitpid(pid, os.WNOHANG)[0] == 0:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)


def test_missing_procfs_does_not_look_like_a_stale_registry(data_store, monkeypatch):
    with session.lock("box") as fd:
        register(fd, detached=True)

        def missing():
            raise FileNotFoundError("proc boot ID missing")

        monkeypatch.setattr(holder_state, "boot_id", missing)
        with pytest.raises(ChrootDistroError, match="proc boot ID missing"):
            registry.active_sessions("box", state_fd=fd, prune=True)


@pytest.mark.parametrize("publish_fails", [False, True])
def test_real_foreground_exec_waits_for_publication(tmp_path, monkeypatch, publish_fails):
    prepared = tmp_path / "prepared"
    executed = tmp_path / "executed"

    def setup(*args, **kwargs):
        prepared.write_text(str(os.getpid()))

    def exec_guest(*args):
        executed.write_text(str(os.getpid()))
        os._exit(0)

    def publish(pid):
        assert prepared.read_text() == str(pid)
        assert pid != os.getpid()
        assert not executed.exists()
        if publish_fails:
            raise ChrootDistroError("publication failed")

    monkeypatch.setattr(chroot, "enter_chroot", setup)
    monkeypatch.setattr(chroot, "_try_exec", exec_guest)
    if publish_fails:
        with pytest.raises(ChrootDistroError, match="publication failed"):
            chroot.chroot_and_run("/guest", ["guest"], on_ready=publish)
        assert not executed.exists()
    else:
        assert chroot.chroot_and_run("/guest", ["guest"], on_ready=publish).returncode == 0
        assert executed.read_text() == prepared.read_text()
