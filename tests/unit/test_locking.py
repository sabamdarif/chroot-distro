"""Protected flock ownership, contention, inheritance and persistent identities."""

import errno
import fcntl
import os
import select
import signal
from pathlib import Path
from unittest.mock import patch

import pytest

from chroot_distro import locking
from chroot_distro.exceptions import LockConflictError
from chroot_distro.helpers import holder_state, session_registry
from chroot_distro.locking import BuildLock, ContainerLock, RunCacheLock


@pytest.fixture(autouse=True)
def exclusive_state():
    locking._held_exclusive.clear()
    yield
    locking._held_exclusive.clear()


def test_shared_and_exclusive_container_ownership(protected_runtime):
    with ContainerLock("box", exclusive=False), ContainerLock("box", exclusive=False):
        assert not ContainerLock("box", exclusive=True).acquire()
        assert locking.container_busy_status("box") == "in use"
        assert locking.busy_locks() == []
    with ContainerLock("box", exclusive=True) as holder:
        assert locking.busy_locks() == [(holder.lock_path, "")]
        with patch.object(locking, "_held_exclusive", set()):
            with pytest.raises(LockConflictError, match="is busy"):
                with ContainerLock("box", exclusive=False):
                    pass
    assert locking.container_busy_status("box") == "idle"
    assert len(list(protected_runtime.glob("container-*.lock"))) == 1


def test_reentrant_exclusive_lock_releases_only_outer_owner():
    with ContainerLock("box", exclusive=True) as holder:
        with ContainerLock("box", exclusive=True) as nested:
            assert nested._reentrant
        with patch.object(locking, "_held_exclusive", set()):
            assert not ContainerLock("box", exclusive=True).acquire()
        assert holder.acquire()
    with ContainerLock("box", exclusive=True):
        pass


@pytest.mark.parametrize("length", [1, 250, 251, 255])
def test_names_have_bounded_persistent_lock_inodes(length):
    name = "x" * length
    with ContainerLock(name, exclusive=True) as holder:
        path = Path(holder.lock_path)
        identity = path.stat()
        assert len(os.fsencode(path.name)) <= 255
        assert path.read_bytes() == b""
    with ContainerLock(name, exclusive=True):
        assert os.path.samestat(identity, path.stat())


def test_build_push_identity_and_independent_targets():
    with BuildLock("myapp", "x86_64") as holder:
        contender = BuildLock("docker.io/library/myapp:latest", "x86_64", command="push")
        assert contender.lock_path == holder.lock_path
        with patch.object(locking, "_held_exclusive", set()):
            assert not contender.acquire()
            with BuildLock("myapp:next", "x86_64"), BuildLock("myapp", "aarch64"):
                pass
    with contender:
        pass


@pytest.mark.parametrize("scope", ["container", "build", "run-cache"])
@pytest.mark.parametrize("failure", ["open", "flock", "inherit"])
def test_protected_lock_failure_never_runs_unlocked(monkeypatch, scope, failure):
    holder = {
        "container": ContainerLock("box", exclusive=True, inheritable=True),
        "build": BuildLock("myapp", "x86_64"),
        "run-cache": RunCacheLock("cache-key"),
    }[scope]
    holder._inheritable = True
    target, name = {
        "open": (holder_state, "open_lock"),
        "flock": (fcntl, "flock"),
        "inherit": (os, "set_inheritable"),
    }[failure]
    with monkeypatch.context() as fault:
        fault.setattr(target, name, lambda *a, **kw: (_ for _ in ()).throw(OSError(errno.EIO, "injected")))
        with pytest.raises(LockConflictError, match="injected"):
            holder.acquire()
    assert holder._fd is None
    assert holder._exclusive_key() not in locking._held_exclusive
    with holder:
        assert os.get_inheritable(holder._fd)


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "directory"])
def test_unsafe_protected_entries_are_refused(protected_runtime, tmp_path, kind, make_hardlink):
    protected_runtime.mkdir()
    victim = tmp_path / "victim"
    victim.write_text("KEEP")
    path = protected_runtime / holder_state.lock_name("container", "box")
    if kind == "symlink":
        path.symlink_to(victim)
    elif kind == "hardlink":
        make_hardlink(victim, path)
    elif kind == "fifo":
        os.mkfifo(path)
    else:
        path.mkdir()
    with pytest.raises(LockConflictError):
        ContainerLock("box", exclusive=True).acquire()
    assert victim.read_text() == "KEEP"


def test_status_uses_verified_sessions_without_creating_state(protected_runtime, monkeypatch):
    assert locking.container_busy_status("box") == "idle"
    assert not protected_runtime.exists()
    monkeypatch.setattr(session_registry, "active_sessions", lambda *a, **kw: [{"pid": 42, "kind": "run"}])
    assert locking.container_busy_status("box") == "in use (PID 42: run)"
    assert not protected_runtime.exists()
    with ContainerLock("box", exclusive=False):
        assert locking.container_busy_status("box") == "in use (PID 42: run)"


def test_status_reports_unknown_when_protected_state_is_unreadable(monkeypatch):
    def denied(*a, **kw):
        raise PermissionError("unreadable")
    monkeypatch.setattr(holder_state, "open_lock", denied)
    assert locking.container_busy_status("box") == "unknown"


def test_cache_deletion_excludes_readers_and_releases_on_failure():
    with locking.cache_activity(exclusive=False):
        with pytest.raises(LockConflictError, match="using the cache"):
            with locking.cache_activity(exclusive=True):
                pass
    with pytest.raises(RuntimeError):
        with locking.cache_activity(exclusive=True):
            raise RuntimeError("injected")
    with locking.cache_activity(exclusive=False):
        pass


@pytest.mark.skipif(not hasattr(os, "fork"), reason="requires fork and flock")
@pytest.mark.parametrize("scope", ["container", "build", "run-cache"])
def test_forked_child_cannot_unlock_parent_or_bypass_ownership(scope, tmp_path):
    def new():
        return {"container": ContainerLock("box", True), "build": BuildLock("app", "x86_64"),
                "run-cache": RunCacheLock("cache-key")}[scope]
    with new() as holder:
        legacy = tmp_path / "runtime/locks"
        legacy.mkdir(parents=True)
        (legacy / "box.lock").touch()
        identity = os.fstat(holder._fd)
        legacy.rename(legacy.with_name("old-locks"))
        child = os.fork()
        if child == 0:
            try:
                holder.release()
                contender = new()
                contender._lock_op |= fcntl.LOCK_NB
                os._exit(1 if contender.acquire() else 0)
            except BaseException:
                os._exit(2)
        assert os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 0
        assert os.path.samestat(identity, os.stat(holder.lock_path))
    with new():
        pass


@pytest.mark.skipif(not hasattr(os, "fork"), reason="requires fork and flock")
def test_locked_run_cache_waits_until_owner_releases(monkeypatch):
    read_fd, write_fd = os.pipe()
    holder = RunCacheLock("cache-key")
    holder.acquire()
    original = fcntl.flock
    child = os.fork()
    if child == 0:
        signal.alarm(5)
        try:
            os.close(read_fd)
            holder.release()
            def report(fd, operation):
                if operation == fcntl.LOCK_EX:
                    try:
                        original(fd, operation | fcntl.LOCK_NB)
                    except BlockingIOError:
                        os.write(write_fd, b"W")
                    else:
                        return
                original(fd, operation)
            monkeypatch.setattr(fcntl, "flock", report)
            with RunCacheLock("cache-key"):
                os.write(write_fd, b"A")
            os._exit(0)
        except BaseException:
            os._exit(2)
    os.close(write_fd)
    try:
        assert select.select([read_fd], [], [], 5)[0]
        assert os.read(read_fd, 1) == b"W"
        assert not select.select([read_fd], [], [], 0)[0]
        holder.release()
        assert select.select([read_fd], [], [], 5)[0]
        assert os.read(read_fd, 1) == b"A"
        assert os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 0
    finally:
        holder.release()
        os.close(read_fd)
