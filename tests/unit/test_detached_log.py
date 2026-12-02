"""Detached log descriptors and failed starts stay inside runtime storage."""

import contextlib
import errno
import os
import socket
import stat
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from chroot_distro import paths
from chroot_distro.commands import login
from chroot_distro.exceptions import ChrootDistroError


@pytest.fixture
def state(tmp_path, monkeypatch):
    runtime = tmp_path / "anchor" / "chroot-distro"
    monkeypatch.setattr(paths, "IS_TERMUX", False)
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(runtime))
    data = runtime / "data" / "box"
    data.mkdir(parents=True)
    return data


def assert_closed(fd):
    with pytest.raises(OSError) as exc:
        os.fstat(fd)
    assert exc.value.errno == errno.EBADF


def test_append_preserves_content_and_all_open_writers(state):
    first = paths.open_container_log("box")
    second = paths.open_container_log("box")
    try:
        assert os.path.samestat(os.fstat(first), os.fstat(second))
        assert stat.S_IMODE(os.fstat(first).st_mode) == 0o600
        os.write(first, b"first\n")
        os.write(second, b"second\n")
        os.write(first, b"third\n")
    finally:
        os.close(first)
        os.close(second)
    assert (state / "run.log").read_bytes() == b"first\nsecond\nthird\n"


def test_existing_log_keeps_its_mode_and_bytes(state):
    entry = state / "run.log"
    entry.write_bytes(b"old\n")
    entry.chmod(0o640)
    fd = paths.open_container_log("box")
    try:
        os.write(fd, b"new\n")
    finally:
        os.close(fd)
    assert entry.read_bytes() == b"old\nnew\n"
    assert stat.S_IMODE(entry.stat().st_mode) == 0o640


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "directory", "socket", "device"])
def test_unsafe_log_is_refused_before_open(state, tmp_path, monkeypatch, kind, make_hardlink):
    victim = tmp_path / "host"
    victim.write_bytes(b"KEEP")
    victim.chmod(0o600)
    entry = state / "run.log"
    with contextlib.ExitStack() as stack:
        if kind == "symlink":
            entry.symlink_to(victim)
        elif kind == "hardlink":
            make_hardlink(victim, entry)
        elif kind == "fifo":
            os.mkfifo(entry)
        elif kind == "directory":
            entry.mkdir()
        else:
            if kind == "socket":
                sock = stack.enter_context(socket.socket(socket.AF_UNIX))
                info = os.fstat(sock.fileno())
            else:
                info = os.stat(os.devnull)
            real_stat = paths.dirfd.lstat_at
            monkeypatch.setattr(
                paths.dirfd,
                "lstat_at",
                lambda fd, leaf: info if leaf == "run.log" else real_stat(fd, leaf),
            )
        opener = Mock(wraps=paths.dirfd.open_regular_at)
        monkeypatch.setattr(paths.dirfd, "open_regular_at", opener)
        with pytest.raises(OSError):
            paths.open_container_log("box")
        opener.assert_not_called()
    assert victim.read_bytes() == b"KEEP"
    assert stat.S_IMODE(victim.stat().st_mode) == 0o600


def test_hardlink_removed_after_initial_stat_is_refused(state, tmp_path, monkeypatch, make_hardlink):
    victim = tmp_path / "host"
    victim.write_bytes(b"KEEP")
    entry = state / "run.log"
    make_hardlink(victim, entry)
    real_stat = paths.dirfd.lstat_at

    def observe(fd, leaf):
        before = real_stat(fd, leaf)
        entry.unlink()
        assert victim.stat().st_nlink == 1
        return before

    monkeypatch.setattr(paths.dirfd, "lstat_at", observe)
    with pytest.raises(OSError):
        paths.open_container_log("box")
    assert victim.read_bytes() == b"KEEP"


@pytest.mark.parametrize("when", ["before", "after"])
@pytest.mark.parametrize("kind", ["symlink", "hardlink", "regular"])
def test_replaced_log_is_never_handed_off(state, tmp_path, monkeypatch, when, kind, make_hardlink):
    victim = tmp_path / "host"
    victim.write_bytes(b"KEEP")
    entry = state / "run.log"
    entry.write_bytes(b"old")
    real_open = paths.dirfd.open_regular_at
    opened_fds = []

    # Keep the original inode allocated so its number cannot be reused.
    def replace():
        entry.rename(state / "old.log")
        if kind == "symlink":
            entry.symlink_to(victim)
        elif kind == "hardlink":
            make_hardlink(victim, entry)
        else:
            entry.write_bytes(b"replacement")

    def opening(fd, leaf, flags, mode):
        if when == "before":
            replace()
        result = real_open(fd, leaf, flags, mode)
        opened_fds.append(result[0])
        if when == "after":
            replace()
        return result

    monkeypatch.setattr(paths.dirfd, "open_regular_at", opening)
    with pytest.raises(OSError):
        paths.open_container_log("box")
    for fd in opened_fds:
        assert_closed(fd)
    assert victim.read_bytes() == b"KEEP"


def test_substituted_host_hardlink_unlinked_before_fstat_is_refused(state, tmp_path, monkeypatch, make_hardlink):
    victim = tmp_path / "host"
    victim.write_bytes(b"KEEP")
    entry = state / "run.log"
    entry.write_bytes(b"old")
    real_open = paths.dirfd.open_file_at
    opened_fds = []

    def opening(fd, leaf, flags, mode):
        entry.unlink()
        make_hardlink(victim, entry)
        result = real_open(fd, leaf, flags, mode)
        entry.unlink()
        assert os.fstat(result).st_nlink == 1
        opened_fds.append(result)
        return result

    monkeypatch.setattr(paths.dirfd, "open_file_at", opening)
    with pytest.raises(OSError):
        paths.open_container_log("box")
    assert_closed(opened_fds[0])
    assert victim.read_bytes() == b"KEEP"


@pytest.mark.parametrize("kind", ["regular", "symlink", "hardlink"])
def test_create_collision_validates_the_winner(state, tmp_path, monkeypatch, kind, make_hardlink):
    entry = state / "run.log"
    victim = tmp_path / "host"
    victim.write_bytes(b"KEEP")
    real_open = paths.dirfd.open_regular_at
    attempts = []

    def opening(fd, leaf, flags, mode):
        attempts.append(flags)
        if len(attempts) == 1:
            if kind == "regular":
                entry.write_bytes(b"peer\n")
            elif kind == "symlink":
                entry.symlink_to(victim)
            else:
                make_hardlink(victim, entry)
        return real_open(fd, leaf, flags, mode)

    monkeypatch.setattr(paths.dirfd, "open_regular_at", opening)
    if kind == "regular":
        fd = paths.open_container_log("box")
        try:
            os.write(fd, b"ours\n")
        finally:
            os.close(fd)
        assert entry.read_bytes() == b"peer\nours\n"
        assert len(attempts) == 2
    else:
        with pytest.raises(OSError):
            paths.open_container_log("box")
        assert len(attempts) == 1
    assert victim.read_bytes() == b"KEEP"


@pytest.mark.parametrize("existing", [False, True])
def test_interrupted_log_validation_closes_file_and_parent(state, monkeypatch, existing):
    if existing:
        (state / "run.log").write_bytes(b"old")
    real_parent = paths.open_container_data_dir
    real_open = paths.dirfd.open_regular_at
    real_stat = paths.dirfd.lstat_at
    descriptors = []

    def parent(name, **kwargs):
        fd = real_parent(name, **kwargs)
        descriptors.append(fd)
        return fd

    def opening(*args, **kwargs):
        result = real_open(*args, **kwargs)
        descriptors.append(result[0])
        return result

    def observe(*args):
        if len(descriptors) == 2:
            raise KeyboardInterrupt
        return real_stat(*args)

    monkeypatch.setattr(paths, "open_container_data_dir", parent)
    monkeypatch.setattr(paths.dirfd, "open_regular_at", opening)
    monkeypatch.setattr(paths.dirfd, "lstat_at", observe)
    with pytest.raises(KeyboardInterrupt):
        paths.open_container_log("box")
    assert len(descriptors) == 2
    for fd in descriptors:
        assert_closed(fd)
    assert (state / "run.log").read_bytes() == (b"old" if existing else b"")


@pytest.mark.parametrize("part", ["runtime", "data", "container"])
def test_log_uses_pinned_parent_after_replacement(state, tmp_path, monkeypatch, part):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "run.log").write_bytes(b"KEEP")
    target = {"runtime": state.parent.parent, "data": state.parent, "container": state}[part]
    saved = tmp_path / "saved"
    relative = state.relative_to(target)
    real_open = paths.open_container_data_dir
    retained = []

    def opening(name, **kwargs):
        fd = real_open(name, **kwargs)
        retained.append(fd)
        target.rename(saved)
        target.symlink_to(outside, target_is_directory=True)
        return fd

    monkeypatch.setattr(paths, "open_container_data_dir", opening)
    fd = paths.open_container_log("box")
    try:
        os.write(fd, b"guest\n")
        assert_closed(retained[0])
    finally:
        os.close(fd)
    assert (saved / relative / "run.log").read_bytes() == b"guest\n"
    assert list(outside.iterdir()) == [outside / "run.log"]
    assert (outside / "run.log").read_bytes() == b"KEEP"


@pytest.mark.parametrize(
    "platform,part",
    [
        (platform, part)
        for platform, parts in (
            ("linux", ("runtime", "data", "container")),
            ("termux", ("runtime", "data", "container", "var", "lib")),
        )
        for part in parts
    ],
)
def test_log_refuses_symlinked_storage_parents(tmp_path, monkeypatch, platform, part):
    anchor = tmp_path / "anchor"
    anchor.mkdir()
    runtime = anchor / ("var/lib/chroot-distro" if platform == "termux" else "chroot-distro")
    monkeypatch.setattr(paths, "IS_TERMUX", platform == "termux")
    monkeypatch.setattr(paths, "TERMUX_PREFIX", str(anchor))
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(runtime))
    target = {
        "runtime": runtime,
        "data": runtime / "data",
        "container": runtime / "data/box",
        "var": anchor / "var",
        "lib": anchor / "var/lib",
    }[part]
    target.parent.mkdir(parents=True, exist_ok=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    target.symlink_to(outside, target_is_directory=True)
    with pytest.raises(OSError):
        paths.open_container_log("box")
    assert list(outside.iterdir()) == []


@pytest.fixture
def detached(state, monkeypatch):
    from chroot_distro.commands.login.chroot_cmd import ChrootConfig
    from chroot_distro.helpers import session

    root = state.parents[1] / "containers/box/rootfs"
    root.mkdir(parents=True)
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(root.parents[1]))
    holder = SimpleNamespace(pid=123, record=None, _live_ns_flags=Mock(return_value=0))
    opts = {
        "shared_display": False, "shared_home": False, "shared_tmp": False,
        "use_namespaces": False, "isolated": False, "minimal": False, "host_dev": False,
        "custom_binds": [], "custom_env": {},
    }
    prepared = login._PreparedLogin(
        ChrootConfig(str(root), ["/bin/sh"]), {}, holder, False,
        session.MountState("a" * 32, None, opts), None, [], "root", False, False,
    )

    def prepare(name, args, fd, *values):
        if prepared.previous_mounts is None:
            session.save_mount_state(name, fd, session.MountState("a" * 32, None, None, pending=True))
        return prepared

    monkeypatch.setattr(login, "_prepare_login", prepare)
    monkeypatch.setattr(login.session, "reap_chroot_processes", Mock(return_value=[]))
    monkeypatch.setattr(login.session_stop, "finish_mount_cleanup", Mock(
        side_effect=lambda name, rootfs, fd, holder: session.reset(name, state_fd=fd),
    ))
    monkeypatch.setattr(login, "enter_chroot", Mock())
    return SimpleNamespace(args=SimpleNamespace(_run_inner=["sh"], detach=True), prepared=prepared)


@pytest.mark.parametrize("failure", ["log", "devnull", "flags", "fork", "after reservation", "interrupt"])
def test_startup_failures_close_resources_before_shared_teardown(detached, state, monkeypatch, failure):
    from chroot_distro.helpers.session_registry import active_sessions

    checked = []
    real_open_log = login.open_container_log
    real_open = open

    def open_log(*args, **kwargs):
        if failure == "log":
            raise OSError("log failed")
        fd = real_open_log(*args, **kwargs)
        checked.append(fd)
        return fd

    def open_devnull(*args, **kwargs):
        if failure == "devnull":
            raise OSError("devnull failed")
        resource = real_open(*args, **kwargs)
        checked.append(resource.fileno())
        return resource

    def spawn(*args, on_ready, **kwargs):
        assert active_sessions() == []
        if failure == "interrupt":
            raise KeyboardInterrupt
        if failure == "after reservation":
            on_ready(os.getpid())
            assert active_sessions()[0]["pid"] == os.getpid()
            raise login.DetachedLaunchError("spawn failed after reservation")
        raise OSError("spawn failed")

    monkeypatch.setattr(login, "open_container_log", open_log)
    monkeypatch.setattr(login, "open", open_devnull, raising=False)
    monkeypatch.setattr(login, "spawn_detached", spawn)
    if failure == "flags":
        detached.prepared.holder._live_ns_flags.side_effect = OSError("flags failed")
    expected = KeyboardInterrupt if failure == "interrupt" else (ChrootDistroError, OSError)
    with pytest.raises(expected):
        login._command_login_inner_once("box", detached.args)
    assert active_sessions() == []
    login.session_stop.finish_mount_cleanup.assert_called_once()
    for fd in checked:
        assert_closed(fd)
    with login.session.lock("box") as fd:
        assert login.session.load_mount_state("box", fd) is None


def test_failed_start_keeps_live_peer_and_existing_options(detached, monkeypatch):
    from chroot_distro.helpers.session_registry import active_sessions, register_session

    previous = detached.prepared.mounts
    detached.prepared.previous_mounts = previous
    with login.session.lock("box") as fd:
        login.session.save_mount_state("box", fd, previous)
        peer = register_session(
            container="box", state_fd=fd, generation=previous.generation, pid=os.getpid(),
            kind="run", command_argv=["old"], user="root", detached=True,
        )

    def fail(*args, on_ready, **kwargs):
        on_ready(os.getpid())
        raise login.DetachedLaunchError("exec failed")

    monkeypatch.setattr(login, "spawn_detached", fail)
    with pytest.raises(ChrootDistroError, match="exec failed"):
        login._command_login_inner_once("box", detached.args)
    assert [record["command"] for record in active_sessions()] == [["old"]]
    with login.session.lock("box") as fd:
        assert login.session.load_mount_state("box", fd) == previous
    login.session_stop.finish_mount_cleanup.assert_not_called()
    login.session.reap_chroot_processes.assert_not_called()
    peer.close()


def test_failed_start_keeps_pending_state_if_a_guest_survives(detached, monkeypatch):
    monkeypatch.setattr(login, "spawn_detached", Mock(side_effect=OSError("fork failed")))
    login.session.reap_chroot_processes.return_value = [888]
    with pytest.raises(ChrootDistroError, match="888"):
        login._command_login_inner_once("box", detached.args)
    with login.session.lock("box") as fd:
        assert login.session.load_mount_state("box", fd).pending
    login.session_stop.finish_mount_cleanup.assert_not_called()


@pytest.mark.parametrize("error", [OSError("status pipe failed"), KeyboardInterrupt()])
def test_uncertain_launch_after_publication_keeps_mounts_and_reservation(detached, monkeypatch, error):
    from chroot_distro.helpers.session_registry import active_sessions

    def spawn(*args, on_ready, **kwargs):
        on_ready(os.getpid())
        raise error

    monkeypatch.setattr(login, "spawn_detached", spawn)
    expected = KeyboardInterrupt if isinstance(error, KeyboardInterrupt) else ChrootDistroError
    with pytest.raises(expected):
        login._command_login_inner_once("box", detached.args)
    with login.session.lock("box") as fd:
        assert login.session.load_mount_state("box", fd).retain_detached
    assert active_sessions()[0]["pid"] == os.getpid()
    login.session_stop.finish_mount_cleanup.assert_not_called()


@pytest.mark.parametrize("fail_after_spawn", [False, True])
def test_successful_spawn_hands_off_log_and_retains_session(detached, state, monkeypatch, capsys, fail_after_spawn):
    from chroot_distro.helpers.session_registry import active_sessions

    def spawn(*args, on_ready, stdout_fd, stderr_fd, **kwargs):
        assert stdout_fd == stderr_fd
        assert "keep_fds" not in kwargs
        on_ready(os.getpid())
        os.write(stdout_fd, b"guest output\n")
        return os.getpid()

    monkeypatch.setattr(login, "spawn_detached", spawn)
    monkeypatch.setattr(login, "container_log_path", lambda name: "/log/\x1b[2J")
    if fail_after_spawn:
        monkeypatch.setattr(login, "log_info", Mock(side_effect=OSError("output failed")))
        with pytest.raises(OSError, match="output failed"):
            login._command_login_inner_once("box", detached.args)
    else:
        login._command_login_inner_once("box", detached.args)
        assert "\x1b[2J" not in capsys.readouterr().err
    assert (state / "run.log").read_bytes() == b"guest output\n"
    assert active_sessions()[0]["pid"] == os.getpid()
    login.session_stop.finish_mount_cleanup.assert_not_called()


@pytest.mark.parametrize("issue", ["other owner", "group-write", "world-write"])
def test_log_refuses_unsafe_ownership_or_permissions(state, monkeypatch, issue):
    path = state / "run.log"
    path.write_text("KEEP")
    mode = 0o644
    if issue == "other owner":
        monkeypatch.setattr(paths.os, "geteuid", lambda: path.stat().st_uid + 1)
    else:
        mode |= 0o020 if issue == "group-write" else 0o002
    path.chmod(mode)
    with pytest.raises(PermissionError, match="unsafe ownership or permissions"):
        paths.open_container_log("box")
    assert path.read_text() == "KEEP"


def test_real_spawn_uses_validated_log_after_parent_closes_it(state):
    fd = paths.open_container_log("box")
    devnull = os.open(os.devnull, os.O_RDONLY)
    try:
        pid = login.spawn_detached(
            [sys.executable, "-c", "import os; os.write(1,b'out'); os.write(2,b'err')"],
            stdin_fd=devnull,
            stdout_fd=fd,
            stderr_fd=fd,
        )
    finally:
        os.close(fd)
        os.close(devnull)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
    assert (state / "run.log").read_bytes() == b"outerr"
