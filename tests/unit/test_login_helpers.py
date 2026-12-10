import errno
import io
import itertools
import json
import os
import signal
import stat
from contextlib import contextmanager, nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import ANY, Mock, patch

import pytest

from chroot_distro import dirfd
from chroot_distro.commands.login import (
    _can_fall_back_to_old_isolated,
    _command_login_inner,
    _MaxIsolationFallback,
    _safe_hostname,
)
from chroot_distro.commands.login.chroot_cmd import build_chroot_config
from chroot_distro.commands.login.env import (
    read_cd_env,
    read_manifest_arch,
    resolve_override,
    resolve_term,
)
from chroot_distro.message import StdoutError
from chroot_distro.syscalls.chroot import PtyOutputError


@pytest.fixture
def session_setup(tmp_path, monkeypatch):
    from chroot_distro import paths
    from chroot_distro.commands import login
    from chroot_distro.parser import build_parser

    rootfs = tmp_path / "containers" / "demo" / "rootfs"
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "bin" / "sh").touch(mode=0o755)
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(rootfs.parent.parent))
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(paths, "IS_TERMUX", False)
    monkeypatch.setattr(login, "IS_TERMUX", False)
    monkeypatch.setattr(login, "detect_nvidia_gpu", Mock(return_value=False))
    monkeypatch.setattr(login.bindings.nvidia_helper, "find_mesa_device_nodes", Mock(return_value=[]))
    monkeypatch.setattr(login.namespace, "check_isolation_conflicts", Mock())
    monkeypatch.setattr(login.namespace, "should_use_namespaces", Mock(return_value=False))
    monkeypatch.setattr(
        login.isolation, "probe_isolation", Mock(return_value=SimpleNamespace(missing_mandatory=False, has_userns=False))
    )
    monkeypatch.setattr(login.isolation, "apply_bind_mounts", Mock(return_value=[]))
    monkeypatch.setattr(login.isolation, "apply_special_mounts", Mock(return_value=False))
    monkeypatch.setattr(login.mount_manager, "get_active_mounts", Mock(return_value=[]))
    monkeypatch.setattr(login.mount_manager, "ensure_rootfs_exec", Mock())
    monkeypatch.setattr(login.mount_manager, "unmount_all", Mock())
    monkeypatch.setattr(login.session, "get_active_chroot_pids", Mock(return_value=[]))
    monkeypatch.setattr(login, "_ensure_guest_arch_runnable", Mock(return_value=login.arch.get_device_cpu_arch()))
    monkeypatch.setattr(login.session, "reap_chroot_processes", Mock(return_value=[]))
    monkeypatch.setattr(login, "register_session", Mock(wraps=login.register_session))
    foreground = Mock(return_value=SimpleNamespace(returncode=0))
    namespaced = Mock(return_value=0)

    def run_foreground(*args, on_ready, **kwargs):
        on_ready(os.getpid())
        return foreground.return_value

    def run_namespaced(*args, on_ready, **kwargs):
        on_ready(os.getpid())
        return namespaced.return_value

    foreground.side_effect = run_foreground
    namespaced.side_effect = run_namespaced
    monkeypatch.setattr(login, "chroot_and_run", foreground)
    monkeypatch.setattr(login, "enter_and_run_with_pty", namespaced)
    args, unknown = build_parser().parse_known_args(["login", "demo", "--", "/bin/sh"])
    assert not unknown
    return login, args, tmp_path / "data" / "demo"


@pytest.mark.parametrize(("mount", "expected"), [
    (None, "termux"),
    ("usr/bin", "termux"),
    ("data", "normal"),
    ("launcher", "normal"),
])
def test_detect_termux_launcher_with_gpu_targets(tmp_path, monkeypatch, mount, expected):
    from chroot_distro.commands import login

    rootfs = tmp_path / "rootfs"
    prefix = "/data/data/com.termux/files/usr"
    monkeypatch.setattr(login, "TERMUX_PREFIX", prefix)
    monkeypatch.setattr(login.mount_manager, "get_active_mounts", lambda _: [str(rootfs / mount)] if mount else [])
    launcher = rootfs / prefix.lstrip("/") / "bin/login"
    launcher.parent.mkdir(parents=True)
    launcher.symlink_to("/launcher")
    (rootfs / "launcher").touch()
    gpu_target = rootfs / "usr/bin/nvidia-smi"
    gpu_target.parent.mkdir(parents=True)
    gpu_target.touch()
    fd_path = tmp_path / "fd"
    fd_path.symlink_to(rootfs, target_is_directory=True)
    monkeypatch.setattr(login, "fd_path", lambda _: str(fd_path))

    assert login._detect_dist_type(str(rootfs)) == expected


def test_login_setup_and_teardown_pin_session_directory(session_setup, monkeypatch):
    login, args, data = session_setup
    calls = []
    for operation in ("load_mount_state", "save_mount_state"):
        original = getattr(login.session, operation)

        def checked(name, fd, *args, original=original, operation=operation):
            assert os.path.samestat(os.fstat(fd), data.stat())
            calls.append(operation)
            return original(name, fd, *args)

        monkeypatch.setattr(login.session, operation, checked)
    login._command_login_inner_once("demo", args)
    assert calls == [
        "load_mount_state", "save_mount_state", "save_mount_state",
        "load_mount_state", "save_mount_state",
    ]


@pytest.mark.parametrize("namespaced", [False, True])
@pytest.mark.parametrize("is_run", [False, True])
def test_first_session_prepares_image_volume_before_mounts(session_setup, monkeypatch, namespaced, is_run):
    from pathlib import Path

    login, args, data = session_setup
    root = Path(login.container_rootfs("demo"))
    volume = root / "image" / "volume"
    volume.parent.mkdir()
    args.user = f"{os.geteuid()}:{os.getegid()}"
    manifest = {"image_config": {"config": {"Volumes": {"/image/volume": {}}}}}
    (root.parent / "manifest.json").write_text(json.dumps(manifest))
    holder = (SimpleNamespace(pid=1234, launcher_pid=1234, record=None, ns_flags=0, _live_ns_flags=lambda: 0)
              if namespaced else None)
    login.namespace.should_use_namespaces.return_value = namespaced
    monkeypatch.setattr(login.namespace, "acquire_holder", Mock(return_value=holder))
    monkeypatch.setattr(login.namespace, "release_holder", Mock())
    monkeypatch.setattr(login.isolation, "finalize_holder", Mock())
    monkeypatch.setattr(login.dirfd, "_mount_id", lambda fd: 1)
    monkeypatch.setattr(login.os, "fchown", Mock())
    if is_run:
        args._run_inner = ["/bin/sh"]

    def mounted(*args, **kwargs):
        assert volume.is_dir()
        return []

    login.mount_manager.ensure_rootfs_exec.side_effect = mounted
    login.isolation.apply_bind_mounts.side_effect = mounted
    login.isolation.apply_special_mounts.side_effect = mounted
    login._command_login_inner_once("demo", args)

    assert volume.is_dir()
    login.isolation.apply_bind_mounts.assert_called_once()
    login.isolation.apply_special_mounts.assert_called_once()
    assert login.mount_manager.ensure_rootfs_exec.called == (not namespaced)


@pytest.mark.parametrize(
    ("termux_host", "dist_type", "mode", "is_run", "prepare_cache"),
    [
        (True, "termux", "default", False, True),
        (True, "termux", "default", True, True),
        (True, "termux", "minimal", False, True),
        (True, "termux", "isolated", False, False),
        (True, "normal", "default", False, False),
        (False, "termux", "default", False, False),
    ],
)
def test_login_termux_cache_setup(session_setup, monkeypatch, termux_host, dist_type, mode, is_run, prepare_cache):
    from pathlib import Path

    login, args, _data = session_setup
    monkeypatch.setattr(login, "IS_TERMUX", termux_host)
    monkeypatch.setattr(login, "TERMUX_APP_PACKAGE", "com.example.termux")
    monkeypatch.setattr(login, "_detect_dist_type", Mock(return_value=dist_type))
    monkeypatch.setattr(login.dirfd, "_mount_id", lambda fd: 1)
    args.user = str(os.geteuid())
    args.minimal = mode == "minimal"
    args.isolated = mode == "isolated"
    if is_run:
        args._run_inner = ["/bin/sh"]
    cache = Path(login.container_rootfs("demo")) / "data/data/com.example.termux/cache"

    def mount(*args, **kwargs):
        assert cache.is_dir() == prepare_cache
        return []

    login.isolation.apply_bind_mounts.side_effect = mount
    login._command_login_inner_once("demo", args)

    assert cache.is_dir() == prepare_cache
    login.isolation.apply_bind_mounts.assert_called_once()


@pytest.mark.parametrize("is_run", [False, True])
def test_login_setup_does_not_write_through_profile_or_hosts_links(session_setup, tmp_path, monkeypatch, is_run):
    from chroot_distro.paths import container_rootfs

    login, args, _ = session_setup
    monkeypatch.setattr(dirfd, "_mount_id", lambda fd: 1)
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: None)
    root = container_rootfs("demo")
    profile = os.path.join(root, "etc/profile.d")
    os.makedirs(profile)
    targets = []
    for name, dest in (
        ("host-profile", os.path.join(profile, "chroot-profile.sh")),
        ("host-hosts", os.path.join(root, "etc/hosts")),
    ):
        target = tmp_path / name
        target.write_text("KEEP\n")
        os.symlink(target, dest)
        targets.append(target)
    args.env = ["FOO=value"]
    if is_run:
        args._run_inner = ["/bin/sh"]

    login._command_login_inner_once("demo", args)

    assert [target.read_text() for target in targets] == ["KEEP\n", "KEEP\n"]
    if not is_run:
        with open(os.path.join(profile, "chroot-profile.sh")) as fh:
            assert fh.read() == "export FOO='value'\n"


@pytest.mark.parametrize("is_run", [False, True], ids=["linux-login", "termux-run"])
@pytest.mark.parametrize("mount_boundary", ["rootfs", "etc", "hosts", "profile.d", "unavailable", None])
def test_login_setup_checks_mounts_for_hosts_profile_and_dns(session_setup, monkeypatch, is_run, mount_boundary):
    from chroot_distro import paths
    from chroot_distro.helpers import rootfs

    login, args, _ = session_setup
    root = Path(login.container_rootfs("demo"))
    etc = root / "etc"
    profile = etc / "profile.d"
    profile.mkdir(parents=True)
    files = {etc / "hosts": "127.0.0.1 localhost\n", etc / "resolv.conf": "nameserver 192.0.2.1\n"}
    for name in ("chroot-profile.sh", "termux-profile.sh", "termux-prefix.sh"):
        files[profile / name] = "# old snippet\n"
    for path, text in files.items():
        path.write_text(text)

    target = {"rootfs": root, "etc": etc, "hosts": etc / "hosts", "profile.d": profile}.get(mount_boundary)

    def mount_id(fd):
        if mount_boundary == "unavailable":
            raise OSError(errno.ENOTSUP, "mount ID unavailable")
        return 2 if target is not None and os.path.samestat(os.fstat(fd), target.stat()) else 1

    monkeypatch.setattr(dirfd, "_mount_id", mount_id)
    monkeypatch.setattr(rootfs, "host_nameservers", lambda: ["192.0.2.2"])
    monkeypatch.setattr(os, "fchown", Mock())
    args.env = ["FOO=value"]
    if is_run:
        monkeypatch.setattr(login, "IS_TERMUX", True)
        monkeypatch.setattr(paths, "IS_TERMUX", True)
        monkeypatch.setattr(paths, "TERMUX_PREFIX", str(root.parents[2]))
        args._run_inner = ["/bin/sh"]

    login._command_login_inner_once("demo", args)

    blocked = mount_boundary in ("rootfs", "etc", "unavailable")
    for path, text in files.items():
        if blocked or (mount_boundary == "hosts" and path.name == "hosts") or (
            mount_boundary == "profile.d" and path.parent == profile
        ):
            assert path.read_text() == text
        elif path.name == "hosts":
            assert "127.0.0.1   demo\n" in path.read_text()
        elif path.name == "resolv.conf":
            assert path.read_text() == "nameserver 192.0.2.2\n"
        elif path.name == "chroot-profile.sh":
            assert path.read_text() == text if is_run else "export FOO='value'\n" in path.read_text()
        elif is_run:
            assert path.read_text() == text
        else:
            assert not path.exists()


@pytest.mark.parametrize("interrupt", [False, True])
def test_first_session_refreshes_dns_after_stale_mount_cleanup(session_setup, monkeypatch, interrupt):
    login, args, data = session_setup
    args.minimal = True
    root = Path(login.container_rootfs("demo"))
    fd_seen = []
    monkeypatch.setattr(dirfd, "_mount_id", lambda fd: 1)

    login.mount_manager.get_active_mounts.side_effect = itertools.chain([[str(root / "proc")]], itertools.repeat([]))

    def refresh(rootfs, *, root_fd, same_mount):
        login.mount_manager.unmount_all.assert_called_once_with(str(root), holder=None)
        login.mount_manager.ensure_rootfs_exec.assert_not_called()
        login.isolation.apply_bind_mounts.assert_not_called()
        assert same_mount
        assert os.path.samestat(root.stat(), os.fstat(root_fd))
        fd_seen.append(root_fd)
        if interrupt:
            raise KeyboardInterrupt

    monkeypatch.setattr(login, "write_resolv_conf", refresh)
    if interrupt:
        with pytest.raises(KeyboardInterrupt):
            login._command_login_inner_once("demo", args)
        login.isolation.apply_bind_mounts.assert_not_called()
    else:
        login._command_login_inner_once("demo", args)
    with login.session.lock("demo") as fd:
        assert login.session.load_mount_state("demo", fd) is None
    assert not (data / "isolation.mode").exists()
    assert len(fd_seen) == 1
    with pytest.raises(OSError, match="Bad file descriptor"):
        os.fstat(fd_seen[0])


def make_live_peer(login, *, holder=None, options=None):
    config = {
        "shared_display": False, "shared_home": False, "shared_tmp": False,
        "use_namespaces": holder is not None, "isolated": False, "minimal": False, "host_dev": False,
        "custom_binds": [], "custom_env": {}, **(options or {}),
    }
    generation = "a" * 32
    with login.session.lock("demo") as fd:
        login.session.save_mount_state("demo", fd, login.session.MountState(
            generation, holder.record.generation if holder and holder.record else None, config,
        ))
        return login.register_session(
            container="demo", state_fd=fd, generation=generation, pid=os.getpid(),
            kind="login", command_argv=["/bin/sh"], user="root",
        )


def test_joining_session_preserves_live_session(session_setup, monkeypatch):
    login, args, _ = session_setup
    login.namespace.should_use_namespaces.return_value = True
    holder = SimpleNamespace(
        pid=1234, record=SimpleNamespace(generation="1" * 32, maximum=False),
        ns_flags=0, _live_ns_flags=lambda: 0,
    )
    monkeypatch.setattr(login.namespace, "get_live_holder", Mock(return_value=holder))
    monkeypatch.setattr(login.namespace, "release_holder", Mock())
    monkeypatch.setattr(login, "_prepare_guest_directories", Mock())
    peer = make_live_peer(login, holder=holder)
    try:
        login._command_login_inner_once("demo", args)
        with login.session.lock("demo") as fd:
            assert len(login.session.live_sessions("demo", fd, login.session.load_mount_state("demo", fd))) == 1
        login.enter_and_run_with_pty.assert_called_once()
        login.mount_manager.unmount_all.assert_not_called()
        login.namespace.release_holder.assert_not_called()
        login._prepare_guest_directories.assert_not_called()
    finally:
        peer.close()


def test_starting_peer_publishes_reservation_before_guest_entry(session_setup):
    login, args, _ = session_setup
    peer = make_live_peer(login)

    def run_guest(*args, on_ready, **kwargs):
        on_ready(os.getpid())
        with login.session.lock("demo") as fd:
            assert len(login.session.live_sessions("demo", fd, login.session.load_mount_state("demo", fd))) == 2
        return SimpleNamespace(returncode=0)

    login.chroot_and_run.side_effect = run_guest
    try:
        login._command_login_inner_once("demo", args)
        with login.session.lock("demo") as fd:
            assert len(login.session.live_sessions("demo", fd, login.session.load_mount_state("demo", fd))) == 1
        login.mount_manager.unmount_all.assert_not_called()
        login.session.reap_chroot_processes.assert_not_called()
    finally:
        peer.close()


@pytest.mark.parametrize("retained", [False, True])
def test_foreground_exit_respects_detached_retention(session_setup, retained):
    from dataclasses import replace

    login, _, _ = session_setup
    handle = make_live_peer(login)
    with login.session.lock("demo") as fd:
        previous = login.session.load_mount_state("demo", fd)
        login.session.save_mount_state("demo", fd, replace(previous, retain_detached=retained))
    login._exit_teardown("demo", login.container_rootfs("demo"), handle)
    assert login.session.reap_chroot_processes.called is not retained
    assert login.mount_manager.unmount_all.called is not retained
    with login.session.lock("demo") as fd:
        assert bool(login.session.load_mount_state("demo", fd)) is retained


def test_delayed_foreground_exit_cannot_touch_new_host_generation(session_setup):
    from dataclasses import replace

    login, _, _ = session_setup
    handle = make_live_peer(login)
    with login.session.lock("demo") as fd:
        before = login.session.load_mount_state("demo", fd)
        login.session.reset("demo", state_fd=fd)
        current = replace(before, generation="b" * 32)
        login.session.save_mount_state("demo", fd, current)
    login._exit_teardown("demo", login.container_rootfs("demo"), handle)
    login.session.reap_chroot_processes.assert_not_called()
    login.mount_manager.unmount_all.assert_not_called()
    with login.session.lock("demo") as fd:
        assert login.session.load_mount_state("demo", fd) == current


def test_join_persists_only_successful_binds_without_covering_live_children(session_setup, tmp_path):
    login, args, _ = session_setup
    root = Path(login.container_rootfs("demo"))
    peer = make_live_peer(login, options={"custom_env": {"FROM_PEER": "verified"}})
    login.mount_manager.get_active_mounts.return_value = [str(root / "parent" / "child")]
    args.bind = [f"{tmp_path}:/parent", f"{tmp_path}:/new:ro", f"{tmp_path}:/skipped:ro"]

    def mount(rootfs, pairs, **kwargs):
        assert len(pairs) == 1
        _, dst = pairs[0]
        assert dst != str(root / "parent")
        return [dst] if dst == str(root / "new") else []

    login.isolation.apply_bind_mounts.side_effect = mount
    try:
        login._command_login_inner_once("demo", args)
        with login.session.lock("demo") as fd:
            state = login.session.load_mount_state("demo", fd)
        assert state.options["custom_binds"] == [f"{tmp_path}:/new:ro"]
        assert login.chroot_and_run.call_args.kwargs["env"]["FROM_PEER"] == "verified"
        login.mount_manager.unmount_all.assert_not_called()
    finally:
        peer.close()


def test_registration_failure_unwinds_first_session_before_exec(session_setup):
    from chroot_distro.exceptions import ChrootDistroError

    login, args, _ = session_setup
    login.register_session.side_effect = ChrootDistroError("cannot reserve the mounts")
    with pytest.raises(ChrootDistroError, match="reserve the mounts"):
        login._command_login_inner_once("demo", args)
    with login.session.lock("demo") as fd:
        assert login.session.load_mount_state("demo", fd) is None
    login.mount_manager.unmount_all.assert_called_once()
    login.chroot_and_run.assert_called_once()


@pytest.mark.parametrize("namespaced", [False, True])
@pytest.mark.parametrize("interrupted", [False, True])
def test_state_publication_failure_retains_pending_state_if_cleanup_fails(
    session_setup, monkeypatch, namespaced, interrupted,
):
    from chroot_distro.exceptions import ChrootDistroError

    login, args, _ = session_setup
    error = KeyboardInterrupt() if interrupted else ChrootDistroError("unsafe state")
    login.namespace.should_use_namespaces.return_value = namespaced
    holder = SimpleNamespace(pid=1234)
    release = Mock(side_effect=ChrootDistroError("cleanup refused"))
    clear = Mock(side_effect=ChrootDistroError("cleanup refused"))
    fallback = Mock(return_value=True)
    monkeypatch.setattr(login.namespace, "acquire_holder", Mock(return_value=holder))
    monkeypatch.setattr(login.namespace, "release_holder", release)
    monkeypatch.setattr(login.namespace, "clear_isolation_mode", clear)
    monkeypatch.setattr(login, "_can_fall_back_to_old_isolated", fallback)
    if namespaced:
        monkeypatch.setattr(login.isolation, "finalize_holder", Mock(side_effect=error))
    else:
        monkeypatch.setattr(login.namespace, "write_isolation_mode", Mock(side_effect=error))
    with pytest.raises(ChrootDistroError, match="cleanup refused") as exc:
        login._command_login_inner_once("demo", args)
    assert exc.value.__context__ is error
    with login.session.lock("demo") as fd:
        assert login.session.load_mount_state("demo", fd).pending
    if namespaced:
        release.assert_called_once_with("demo", holder, state_fd=ANY)
        clear.assert_not_called()
    else:
        release.assert_not_called()
        clear.assert_called_once_with("demo", state_fd=ANY)
    fallback.assert_not_called()


def test_unsafe_holder_join_preserves_live_peer(session_setup, monkeypatch):
    from chroot_distro.exceptions import ChrootDistroError

    login, args, _ = session_setup
    peer = make_live_peer(login)
    error = ChrootDistroError("unsafe holder flags")
    monkeypatch.setattr(login.namespace, "get_live_holder", Mock(side_effect=error))
    try:
        with pytest.raises(ChrootDistroError) as exc:
            login._command_login_inner_once("demo", args)
        assert exc.value is error
        with login.session.lock("demo") as fd:
            assert len(login.session.live_sessions("demo", fd, login.session.load_mount_state("demo", fd))) == 1
        login.mount_manager.unmount_all.assert_not_called()
    finally:
        peer.close()


@pytest.mark.parametrize(("command", "joining"), [("login", False), ("login", True), ("run", True)])
@pytest.mark.parametrize("requested", [False, True])
def test_parked_holder_forwards_no_new_privs(session_setup, monkeypatch, command, joining, requested):
    from chroot_distro import cli, paths
    from chroot_distro.commands import run

    login, _, data = session_setup
    holder = SimpleNamespace(pid=1234, record=None, ns_flags=0, _live_ns_flags=Mock(return_value=0))
    acquire = Mock(return_value=holder)
    reuse = Mock(return_value=holder if joining else None)
    login.namespace.should_use_namespaces.return_value = True
    monkeypatch.setattr(login.namespace, "acquire_holder", acquire)
    monkeypatch.setattr(login.namespace, "get_live_holder", reuse)
    monkeypatch.setattr(login.namespace, "release_holder", Mock())
    monkeypatch.setattr(login.isolation, "finalize_holder", Mock())
    monkeypatch.setattr(login, "detect_nvidia_gpu", Mock(return_value=False))
    peer = make_live_peer(login, holder=holder) if joining else None

    def enter_guest(pid, flags, argv, *, setup, on_ready, **kwargs):
        assert pid == holder.pid
        setup()
        on_ready(os.getpid())
        return 0

    enter_chroot = Mock()
    monkeypatch.setattr(login, "enter_chroot", enter_chroot)
    monkeypatch.setattr(login, "enter_and_run_with_pty", enter_guest)
    monkeypatch.setattr(cli, "_ensure_root_user", Mock())
    monkeypatch.setattr(login, "ContainerLock", Mock(side_effect=lambda *args, **kwargs: nullcontext()))
    monkeypatch.setattr(run, "ContainerLock", login.ContainerLock)
    arguments = ["chroot-distro", command, "demo"]
    if requested:
        arguments.append("--no-new-privs")
    if command == "run":
        with open(paths.container_manifest("demo"), "w") as fh:
            json.dump({"image_config": {"config": {"Cmd": ["/bin/sh"]}}}, fh)
    else:
        arguments.extend(["--", "true"])
    monkeypatch.setattr("sys.argv", arguments)

    cli.main()

    assert acquire.call_count == (0 if joining else 1)
    assert reuse.call_count >= 1
    enter_chroot.assert_called_once()
    assert enter_chroot.call_args.kwargs.get("no_new_privs", False) is requested
    with login.session.lock("demo") as fd:
        assert bool(login.session.load_mount_state("demo", fd)) is joining
    if peer is not None:
        peer.close()


@pytest.mark.parametrize("command", ["login", "run"])
@pytest.mark.parametrize("error", [errno.EPIPE, errno.EBADF, errno.ENOSPC])
def test_cli_reports_pty_stdout_failure_after_session_teardown(session_setup, monkeypatch, capsys, command, error):
    from chroot_distro import cli, paths

    login, _, data = session_setup
    manifest = paths.container_manifest("demo")
    with open(manifest, "w") as fh:
        json.dump({"image_config": {"config": {"Cmd": ["/bin/sh"]}}}, fh)
    handle = SimpleNamespace(close=Mock())
    release_lock = Mock()

    @contextmanager
    def container_lock(*args, **kwargs):
        try:
            yield
        finally:
            with login.session.lock("demo") as fd:
                assert login.session.load_mount_state("demo", fd) is None
            handle.close.assert_called_once_with()
            release_lock()

    def redirect_stdout(src, dst):
        release_lock.assert_called_once_with()
        assert dst == 1

    redirect = Mock(side_effect=redirect_stdout)
    monkeypatch.setattr(cli, "os", SimpleNamespace(devnull=os.devnull, dup2=redirect))
    monkeypatch.setattr("sys.__stdout__", None if error == errno.EBADF else Mock(fileno=Mock(return_value=1)))
    monkeypatch.setattr(cli, "_ensure_root_user", Mock())
    monkeypatch.setattr(login, "ContainerLock", container_lock)
    real_register = login.register_session

    def register(**kwargs):
        actual = real_register(**kwargs)
        handle.generation = actual.generation
        handle.close.side_effect = actual.close
        return handle

    def run_guest(*args, on_ready, **kwargs):
        on_ready(os.getpid())
        raise PtyOutputError(error, os.strerror(error))

    monkeypatch.setattr(login, "register_session", register)
    monkeypatch.setattr(login, "chroot_and_run", Mock(side_effect=run_guest))
    arguments = ["chroot-distro", command, "demo"]
    if command == "login":
        arguments.extend(["--", "/bin/sh"])
    monkeypatch.setattr("sys.argv", arguments)

    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 1
    release_lock.assert_called_once_with()
    login.chroot_and_run.assert_called_once()
    login.mount_manager.unmount_all.assert_called_once()
    stderr = capsys.readouterr().err
    if error == errno.ENOSPC:
        assert "could not forward guest output to stdout" in stderr
        assert os.strerror(error) in stderr
    else:
        assert stderr == ""
    assert redirect.call_count == (1 if error == errno.EPIPE else 0)


def test_safe_hostname_valid_tokens():
    assert _safe_hostname("alpine") == "alpine"
    assert _safe_hostname("web-01") == "web-01"
    assert _safe_hostname("a.b.c") == "a.b.c"


def test_safe_hostname_rejects_underscore_and_empty():
    # underscores are valid container names but not safe hostnames
    assert _safe_hostname("my_box") == "localhost"
    assert _safe_hostname("") == "localhost"


def test_safe_hostname_rejects_overlong_label():
    assert _safe_hostname("a" * 64) == "localhost"
    # each label must be <= 63 even if the whole string is longer
    assert _safe_hostname("ok." + "b" * 64) == "localhost"


def test_can_fall_back_only_on_termux_max_isolation_once():
    """Fallback is allowed only on Termux, only under max isolation, and only
    until the one-shot opt-out flag is set."""
    import chroot_distro.commands.login as login_mod

    with patch.object(login_mod, "IS_TERMUX", True):
        # Eligible: Termux + max isolation + not yet retried.
        assert _can_fall_back_to_old_isolated(True, SimpleNamespace()) is True
        # Not eligible once the opt-out has been set (prevents a retry loop).
        assert _can_fall_back_to_old_isolated(True, SimpleNamespace(_disable_max_isolation=True)) is False
        # Not eligible when max isolation is already off.
        assert _can_fall_back_to_old_isolated(False, SimpleNamespace()) is False

    # Never eligible on a non-Termux (real Linux) host: keep refusing there.
    with patch.object(login_mod, "IS_TERMUX", False):
        assert _can_fall_back_to_old_isolated(True, SimpleNamespace()) is False


def test_command_login_inner_retries_once_on_fallback():
    """The wrapper retries the login exactly once with max isolation disabled
    when the inner run raises _MaxIsolationFallback, then propagates a second
    failure unchanged."""
    import chroot_distro.commands.login as login_mod

    calls = []

    def fake_once(container_name, args):
        calls.append(getattr(args, "_disable_max_isolation", False))
        if len(calls) == 1:
            raise _MaxIsolationFallback("selinux denied tmpfs /dev")
        # Second call (fallback) succeeds.

    args = SimpleNamespace()
    with (
        patch.object(login_mod, "_command_login_inner_once", side_effect=fake_once),
        patch.object(login_mod, "warn"),
    ):
        _command_login_inner("debian", args)

    assert calls == [False, True]
    assert args._disable_max_isolation is True


def test_command_login_inner_does_not_retry_twice():
    """A second _MaxIsolationFallback (should not normally happen, since the
    retry disables max isolation) is not swallowed into an infinite loop."""
    import chroot_distro.commands.login as login_mod

    calls = []

    def always_fallback(container_name, args):
        calls.append(True)
        raise _MaxIsolationFallback("still failing")

    with (
        patch.object(login_mod, "_command_login_inner_once", side_effect=always_fallback),
        patch.object(login_mod, "warn"),
    ):
        try:
            _command_login_inner("debian", SimpleNamespace())
            raised = False
        except _MaxIsolationFallback:
            raised = True

    # Wrapper only catches the first; the second propagates (no infinite loop).
    assert raised is True
    assert len(calls) == 2


def test_resolve_term_empty():
    assert resolve_term("/fake/rootfs", "") == "xterm-256color"
    assert resolve_term("/fake/rootfs", None) == "xterm-256color"


def test_resolve_term_invalid_char():
    assert resolve_term("/fake/rootfs", "-xterm") == "xterm-256color"


def test_resolve_term_exists(tmp_path):
    # Setup dummy terminfo folder inside tmp_path
    terminfo_dir = tmp_path / "usr" / "share" / "terminfo" / "x"
    terminfo_dir.mkdir(parents=True)
    ghostty_file = terminfo_dir / "xterm-ghostty"
    ghostty_file.touch()

    # Should resolve successfully
    res = resolve_term(str(tmp_path), "xterm-ghostty")
    assert res == "xterm-ghostty"


def test_resolve_term_not_exists(tmp_path):
    res = resolve_term(str(tmp_path), "nonexistent-terminal-type")
    assert res == "xterm-256color"


def test_resolve_term_exists_termux(tmp_path):
    from chroot_distro.commands.login.env import TERMUX_PREFIX

    termux_usr = TERMUX_PREFIX.lstrip("/")

    # Setup dummy terminfo folder inside tmp_path under Termux path
    terminfo_dir = tmp_path / termux_usr / "share" / "terminfo" / "x"
    terminfo_dir.mkdir(parents=True)
    ghostty_file = terminfo_dir / "xterm-ghostty"
    ghostty_file.touch()

    # Should resolve successfully
    res = resolve_term(str(tmp_path), "xterm-ghostty")
    assert res == "xterm-ghostty"


def test_build_chroot_config_fault_tolerant_cd(tmp_path):
    # A workdir with /bin/sh present wraps the command in a fault-tolerant cd.
    rootfs = tmp_path / "rootfs"
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "bin" / "sh").touch(mode=0o755)
    (rootfs / "bin" / "sh").chmod(0o755)

    config = build_chroot_config(
        rootfs=str(rootfs),
        login_uid="1000",
        login_gid="1000",
        groups=["1000", "4"],
        workdir="/home/saba",
        inner_cmd=["/bin/bash", "-l"],
    )

    assert config.rootfs == str(rootfs)
    assert (config.uid, config.gid) == (1000, 1000)
    assert config.groups == [1000, 4]

    assert config.command[:2] == ["/bin/sh", "-c"]
    assert "cd /home/saba 2>/dev/null || cd /" in config.command[2]
    assert "exec /bin/bash -l" in config.command[2]
    # The cd happens inside the wrapper, so the chroot itself starts at /.
    assert config.workdir == "/"


def test_build_chroot_config_no_workdir():
    config = build_chroot_config(
        rootfs="/fake/rootfs",
        login_uid="1000",
        login_gid="1000",
        groups=["1000", "4"],
        workdir="",
        inner_cmd=["/bin/bash", "-l"],
    )
    # Without a workdir there is nothing to cd to, so no shell wrapper.
    assert config.command == ["/bin/bash", "-l"]
    assert config.workdir == "/"


def test_build_chroot_config_distroless_no_shell(tmp_path):
    """Distroless images without /bin/sh should skip the cd wrapper."""
    rootfs = tmp_path / "rootfs"
    rootfs.mkdir()
    # No /bin/sh created, simulating a distroless image like cloudflare/cloudflared

    config = build_chroot_config(
        rootfs=str(rootfs),
        login_uid="65532",
        login_gid="65532",
        workdir="/home/nonroot",
        inner_cmd=["/usr/local/bin/cloudflared", "--help"],
    )

    assert config.rootfs == str(rootfs)
    assert config.command == ["/usr/local/bin/cloudflared", "--help"]
    assert config.workdir == "/"


def test_build_chroot_config_shell_symlink_escapes_rootfs(tmp_path):
    """A /bin/sh symlink pointing outside the rootfs must not be used as the
    workdir wrapper shell (e.g. bind-mounted host $PREFIX on Termux). The
    command should then be run directly without a shell wrapper."""
    rootfs = tmp_path / "rootfs"
    (rootfs / "bin").mkdir(parents=True)
    outside = tmp_path / "host_usr" / "bin"
    outside.mkdir(parents=True)
    (outside / "sh").touch()
    (outside / "sh").chmod(0o755)
    # /bin/sh in the rootfs is a symlink to a file *outside* the rootfs tree.
    os.symlink(str(outside / "sh"), rootfs / "bin" / "sh")

    config = build_chroot_config(
        rootfs=str(rootfs),
        workdir="/home/nonroot",
        inner_cmd=["/app", "--help"],
    )
    assert config.command == ["/app", "--help"]


def test_build_chroot_config_run_skips_workdir_wrapper(tmp_path):
    """For `run` (is_run=True), a non-root workdir must NOT wrap the command in
    a shell, even when a real /bin/sh exists in the rootfs (which on Termux can
    be the host $PREFIX shell exposed via a bind-mounted /data)."""
    rootfs = tmp_path / "rootfs"
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "bin" / "sh").touch(mode=0o755)
    (rootfs / "bin" / "sh").chmod(0o755)

    config = build_chroot_config(
        rootfs=str(rootfs),
        workdir="/home/nonroot",
        inner_cmd=["/usr/local/bin/cloudflared", "--help"],
        is_run=True,
    )

    assert config.command == ["/usr/local/bin/cloudflared", "--help"]
    assert config.workdir == "/home/nonroot"


def test_build_chroot_config_distroless_workdir_root(tmp_path):
    """Distroless images with workdir='/' should not attempt any wrapping."""
    rootfs = tmp_path / "rootfs"
    rootfs.mkdir()

    config = build_chroot_config(
        rootfs=str(rootfs),
        workdir="/",
        inner_cmd=["/cloudflared", "tunnel"],
    )

    assert config.command == ["/cloudflared", "tunnel"]
    assert config.workdir == "/"


def test_get_bindings_home_sharing():
    from chroot_distro.commands.login.bindings import get_bindings

    # 1. Root without --shared-home: no host home bind (matches proot-distro)
    with patch("os.path.exists", return_value=True), patch("chroot_distro.commands.login.bindings.IS_TERMUX", False):
        binds, _ = get_bindings(
            rootfs="/fake/rootfs", minimal=False, isolated=False, shared_home=False, login_home="/root"
        )
        home_binds = [dst for src, dst in binds if dst.endswith("/root")]
        assert len(home_binds) == 0

    # 1b. Root with --shared-home: host home bind-mounted to /root
    with patch("os.path.exists", return_value=True), patch("chroot_distro.commands.login.bindings.IS_TERMUX", False):
        binds, _ = get_bindings(
            rootfs="/fake/rootfs", minimal=False, isolated=False, shared_home=True, login_home="/root"
        )
        home_binds = [dst for src, dst in binds if dst.endswith("/root")]
        assert len(home_binds) == 1

    # 2. With login_home="/home/saba", it should NOT automatically share the home directory
    # unless shared_home=True is explicitly passed.
    with patch("os.path.exists", return_value=True), patch("chroot_distro.commands.login.bindings.IS_TERMUX", False):
        binds, _ = get_bindings(
            rootfs="/fake/rootfs", minimal=False, isolated=False, shared_home=False, login_home="/home/saba"
        )
        home_binds = [dst for src, dst in binds if dst.endswith("/home/saba")]
        assert len(home_binds) == 0

    # 3. With login_home="/home/saba" and shared_home=True, it should share it
    with patch("os.path.exists", return_value=True), patch("chroot_distro.commands.login.bindings.IS_TERMUX", False):
        binds, _ = get_bindings(
            rootfs="/fake/rootfs", minimal=False, isolated=False, shared_home=True, login_home="/home/saba"
        )
        home_binds = [dst for src, dst in binds if dst.endswith("/home/saba")]
        assert len(home_binds) == 1

    # 4. On Termux with --shared-home, bind TERMUX_HOME onto the guest passwd home
    termux_home = "/data/data/com.termux/files/home"
    guest_home = "/home/saba"
    with (
        patch("os.path.exists", return_value=True),
        patch("os.path.isdir", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", True),
        patch("chroot_distro.commands.login.bindings.TERMUX_HOME", termux_home),
        patch("chroot_distro.commands.login.bindings.system_bindings", return_value=[]),
        patch("chroot_distro.commands.login.bindings.storage_bindings", return_value=[]),
        patch("chroot_distro.commands.login.bindings.dalvik_cache_bindings", return_value=[]),
        patch("chroot_distro.commands.login.bindings.termux_app_bindings", return_value=[]),
        patch("chroot_distro.commands.login.bindings.TERMUX_PREFIX", "/data/data/com.termux/files/usr"),
    ):
        binds, _ = get_bindings(
            rootfs="/fake/rootfs",
            minimal=False,
            isolated=False,
            shared_home=True,
            login_home=guest_home,
        )
        termux_binds = [(src, dst) for src, dst in binds if src == termux_home and dst.endswith("/home/saba")]
        assert len(termux_binds) == 1
        data_binds = [(src, dst) for src, dst in binds if src == "/data" and dst.endswith("data")]
        assert len(data_binds) == 1


def test_build_termux_env_scrubs_linker_preloads():
    from chroot_distro.commands.login import _build_termux_env

    env = _build_termux_env(
        "/fake/rootfs",
        [],
        ["LD_PRELOAD=/host/libtermux-exec.so", "LD_LIBRARY_PATH=/host/lib", "FOO=bar"],
        minimal=False,
        isolated=False,
    )
    assert "LD_PRELOAD" not in env
    assert "LD_LIBRARY_PATH" not in env
    assert env["FOO"] == "bar"
    assert env["ANDROID_DATA"] == "/data"
    assert env["ANDROID_ROOT"] == "/system"
    assert env["LANG"] == "en_US.UTF-8"


def test_build_termux_env_minimal_still_scrubs_preloads():
    from chroot_distro.commands.login import _build_termux_env

    env = _build_termux_env(
        "/fake/rootfs",
        [],
        ["LD_PRELOAD=/host/libtermux-exec.so"],
        minimal=True,
        isolated=False,
    )
    assert "LD_PRELOAD" not in env
    # minimal mode does not inject the android entrypoint vars
    assert "ANDROID_DATA" not in env


def test_build_termux_env_never_sets_ld_preload_even_with_guest_shim(tmp_path):
    """Even when a guest libtermux-exec shim exists in the rootfs, the chroot
    must be entered WITHOUT LD_PRELOAD. A stale/host-prefixed preload
    the guest linker cannot resolve triggers the "helper program for dynamic
    executables" banner."""
    from chroot_distro.commands.login import TERMUX_PREFIX, _build_termux_env

    rootfs = tmp_path / "rootfs"
    lib_dir = rootfs / TERMUX_PREFIX.lstrip("/") / "lib"
    lib_dir.mkdir(parents=True)
    (lib_dir / "libtermux-exec-ld-preload.so").touch()

    env = _build_termux_env(
        str(rootfs),
        [],
        ["LD_PRELOAD=/host/libtermux-exec-ld-preload.so", "LD_LIBRARY_PATH=/host/lib"],
        minimal=False,
        isolated=False,
    )
    assert "LD_PRELOAD" not in env
    assert "LD_LIBRARY_PATH" not in env


def test_resolve_host_home_uses_sudo_user_not_container_name():
    from chroot_distro.commands.login.passwd import resolve_host_home

    with (
        patch("os.getuid", return_value=0),
        patch.dict(
            os.environ,
            {
                "HOME": "/root",
                "USER": "root",
                "SUDO_USER": "sabamdarif",
            },
            clear=False,
        ),
        patch("pwd.getpwnam", side_effect=lambda n: type("pw", (), {"pw_dir": f"/host/home/{n}"})()),
    ):
        assert resolve_host_home("saba") == "/host/home/sabamdarif"
        # Root logins share the invoking user's home too: sudo resets $HOME
        # to /root, which is the host root's home, not the invoker's.
        assert resolve_host_home("root") == "/host/home/sabamdarif"


def test_resolve_host_home_returns_none_for_unknown_guest_user():
    from chroot_distro.commands.login.passwd import resolve_host_home

    with (
        patch("os.getuid", return_value=0),
        patch.dict(os.environ, {"HOME": "/root", "USER": "root"}, clear=False),
        patch("pwd.getpwnam", side_effect=KeyError("missing")),
    ):
        assert resolve_host_home("saba") is None
        assert resolve_host_home("root") == "/root"


@pytest.mark.parametrize("termux", [False, True])
@pytest.mark.parametrize("is_run", [False, True])
def test_shared_home_aligns_named_account_without_changing_shadow(session_setup, tmp_path, monkeypatch, termux, is_run):
    from pathlib import Path

    login, args, _ = session_setup
    root = Path(login.container_rootfs("demo"))
    (root / "etc").mkdir()
    (root / "home/saba").mkdir(parents=True)
    passwd = root / "etc/passwd"
    passwd.write_text("saba:x:10328:10328:Saba:/home/saba:/bin/sh\n")
    (root / "etc/group").write_text("demo:x:6000:saba\n")
    shadow = root / "etc/shadow"
    shadow.write_text("saba:!:18446:0:99999:7:::\n")
    before = shadow.read_bytes(), shadow.stat()
    host_home = tmp_path / "host"
    host_home.mkdir()
    owner_ids = (10428, 10428) if termux else (os.getuid(), os.getgid())
    if owner_ids[0] == 0:
        pytest.skip("Linux fixture needs a nonroot host home")
    monkeypatch.setattr(login, "IS_TERMUX", termux)
    monkeypatch.setattr(login, "termux_home_owner_ids", lambda: owner_ids)
    monkeypatch.setattr(login, "resolve_host_home", lambda _: str(host_home))
    monkeypatch.setattr(login.bindings, "resolve_host_home", lambda _: str(host_home))
    monkeypatch.setattr(login, "TERMUX_HOME", str(host_home))
    monkeypatch.setattr(login.dirfd, "_mount_id", lambda fd: 1)
    monkeypatch.setattr(os, "fchown", lambda *args: None)
    config = Mock(wraps=login.build_chroot_config)
    monkeypatch.setattr(login, "build_chroot_config", config)

    args.user = "saba:demo"
    args.shared_home = True
    if is_run:
        args._run_inner = ["/bin/sh"]

    login._command_login_inner_once("demo", args)

    assert passwd.read_text() == f"saba:x:{owner_ids[0]}:{owner_ids[1]}:Saba:/home/saba:/bin/sh\n"
    assert shadow.read_bytes() == before[0]
    assert os.path.samestat(shadow.stat(), before[1])
    assert str(config.call_args.kwargs["login_uid"]) == str(owner_ids[0])
    assert str(config.call_args.kwargs["login_gid"]) == "6000"


@pytest.mark.parametrize("is_run", [False, True])
@pytest.mark.parametrize(
    ("uid_matches", "bus_source", "warns"),
    [(False, "host", True), (True, "host", False), (False, "override", False), (False, "absent", False)],
)
def test_shared_display_preserves_guest_home_and_uid(
    session_setup, tmp_path, monkeypatch, capsys, is_run, uid_matches, bus_source, warns
):
    login, args, _ = session_setup
    root = Path(login.container_rootfs("demo"))
    home = root / "home/guest"
    home.mkdir(parents=True, mode=0o700)
    private_file = home / "private"
    private_file.write_text("keep")
    home_stat = home.stat()
    file_stat = private_file.stat()
    uid = home_stat.st_uid or 1500
    gid = home_stat.st_gid
    host_uid = uid if uid_matches else uid + 1
    (root / "etc").mkdir()
    passwd = root / "etc/passwd"
    account = f"guest:x:{uid}:{gid}::/home/guest:/bin/sh\n"
    passwd.write_text(account)
    host_home = tmp_path / "desktop-home"
    host_home.mkdir()
    real_stat = os.stat
    host_stat = list(host_home.stat())
    host_stat[stat.ST_UID] = host_uid

    def stat_with_host_uid(path, *args, **kwargs):
        if path == str(host_home):
            return os.stat_result(host_stat)
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(login.dirfd, "_mount_id", lambda fd: 1)
    monkeypatch.setattr(login, "resolve_invoking_uid", lambda: host_uid)
    monkeypatch.setattr(login, "resolve_host_home", lambda _: str(host_home))
    monkeypatch.setattr(os, "stat", stat_with_host_uid)
    display_env = {"DISPLAY": ":42", "XAUTHORITY": "/host/cookie", "XDG_RUNTIME_DIR": "/host/runtime"}
    if bus_source != "absent":
        display_env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/host/runtime/bus"
    monkeypatch.setattr(login, "resolve_display_env", lambda overrides: login.DisplaySetup(
        env={key: value for key, value in display_env.items() if key not in overrides},
    ))
    cookie_entries = [Mock()]
    monkeypatch.setattr(login, "read_display_cookie", Mock(return_value=cookie_entries))
    cookie = Mock(return_value="/guest/cookie")
    monkeypatch.setattr(login, "provision_guest_xauthority", cookie)
    config = Mock(wraps=login.build_chroot_config)
    monkeypatch.setattr(login, "build_chroot_config", config)
    args.user = "guest"
    args.shared_display = True
    args.env = ["DBUS_SESSION_BUS_ADDRESS=unix:path=/guest/bus"] if bus_source == "override" else []
    if is_run:
        args._run_inner = ["/bin/sh"]

    login._command_login_inner_once("demo", args)

    assert passwd.read_text() == account
    assert (home.stat().st_mode, home.stat().st_uid, home.stat().st_gid) == (
        home_stat.st_mode, home_stat.st_uid, home_stat.st_gid
    )
    assert (private_file.stat().st_mode, private_file.stat().st_uid, private_file.stat().st_gid) == (
        file_stat.st_mode, file_stat.st_uid, file_stat.st_gid
    )
    assert private_file.read_text() == "keep"
    assert int(config.call_args.kwargs["login_uid"]) == uid
    cookie.assert_called_once_with(
        str(root), None, entries=cookie_entries, guest_uid=uid, guest_gid=gid
    )
    output = capsys.readouterr()
    assert ("access the host session bus" in output.err) == warns
    assert login.chroot_and_run.call_args.kwargs["env"]["XAUTHORITY"] == "/guest/cookie"


def test_termux_home_owner_ids(tmp_path):
    from chroot_distro.helpers.android import termux_home_owner_ids

    home = tmp_path / "home"
    home.mkdir()
    uid, gid = os.getuid(), os.getgid()
    os.chown(home, uid, gid)
    with patch("chroot_distro.helpers.android.TERMUX_HOME", str(home)):
        assert termux_home_owner_ids() == (uid, gid)


def test_ensure_rootfs_exec_skips_when_suid_and_exec_present(tmp_path, monkeypatch):
    from chroot_distro.helpers import mount_manager

    rootfs = tmp_path / "containers" / "c" / "rootfs"
    rootfs.mkdir(parents=True)
    monkeypatch.setattr(mount_manager, "_containing_mount_options", lambda _path: "rw,relatime")
    calls = []
    monkeypatch.setattr(mount_manager, "native_mount", lambda *args: calls.append(args))

    assert mount_manager.ensure_rootfs_exec(str(rootfs)) is False
    assert calls == []


def test_ensure_rootfs_exec_binds_rootfs_and_release_removes_it(tmp_path, monkeypatch):
    from chroot_distro.helpers import mount_manager
    from chroot_distro.syscalls.mount import MS_BIND, MS_NOEXEC, MS_NOSUID, MS_RELATIME, MS_REMOUNT, MS_SLAVE

    rootfs = tmp_path / "containers" / "c" / "rootfs"
    rootfs.mkdir(parents=True)
    mounted = {"value": False}
    calls = []
    opened = []

    def fake_native_mount(source, target, fstype=None, flags=0, data=None):
        calls.append(flags)
        if flags & MS_BIND and not flags & MS_REMOUNT:
            mounted["value"] = True

    original_open = mount_manager.mount_targets.open_rootfs_fd

    def fake_open_rootfs(path):
        opened.append(True)
        return original_open(path)

    monkeypatch.setattr(mount_manager, "_rootfs_mount", lambda path, **kwargs: object() if mounted["value"] else None)
    monkeypatch.setattr(mount_manager, "native_mount", fake_native_mount)
    monkeypatch.setattr(mount_manager, "set_propagation", lambda _target, flags: calls.append(flags))
    monkeypatch.setattr(mount_manager.mount_targets, "open_rootfs_fd", fake_open_rootfs)
    monkeypatch.setattr(
        mount_manager,
        "_containing_mount_options",
        lambda _path: "rw,nosuid,nodev,noexec,relatime",
    )

    assert mount_manager.ensure_rootfs_exec(str(rootfs)) is True
    marker = tmp_path / "containers" / "c" / ".rootfs_exec_mount"
    assert marker.exists()
    assert len(opened) == 2, "the remount must re-resolve the rootfs after the bind"
    assert calls[0] == MS_BIND
    assert calls[1:-1] == [MS_SLAVE]
    assert calls[-1] & MS_REMOUNT
    assert not calls[-1] & MS_NOSUID
    assert not calls[-1] & MS_NOEXEC
    assert calls[-1] & MS_RELATIME

    unmounted = []

    def fake_safe_unmount(target, holder=None, *, rootfs):
        assert rootfs == target
        unmounted.append(target)
        mounted["value"] = False

    monkeypatch.setattr(mount_manager, "safe_unmount", fake_safe_unmount)
    mount_manager.release_rootfs_exec(str(rootfs))
    assert unmounted == [os.path.realpath(str(rootfs))]
    assert not marker.exists()


def test_special_mounts_default():
    from chroot_distro.commands.login.bindings import get_special_mounts

    with patch("os.path.exists", return_value=False), patch("chroot_distro.commands.login.bindings.IS_TERMUX", False):
        specials = get_special_mounts("/fake/rootfs")

        # In non-Termux/Linux by default, it should at least return devpts
        assert len(specials) >= 1
        assert any(s.fstype == "proc" for s in specials)
        devpts_mount = [s for s in specials if s.fstype == "devpts"]
        assert len(devpts_mount) == 1
        assert devpts_mount[0].target == "/dev/pts"
        assert devpts_mount[0].optional is False


def test_special_mounts_isolated_includes_proc():
    from chroot_distro.commands.login.bindings import get_special_mounts

    with (
        patch("os.path.exists", return_value=False),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
        patch("chroot_distro.commands.login.bindings._fs_supported", return_value=True),
    ):
        specials = get_special_mounts("/fake/rootfs", isolated=True)
        proc_mounts = [s for s in specials if s.fstype == "proc"]
        assert len(proc_mounts) == 1
        assert proc_mounts[0].target == "/proc"
        assert proc_mounts[0].optional is False
        # Fresh-first order: the /dev tmpfs leads the list.
        assert specials[0].fstype == "tmpfs" and specials[0].target == "/dev"


def test_special_mounts_termux_all():
    from chroot_distro.commands.login.bindings import get_special_mounts

    with (
        patch("os.path.exists", return_value=False),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", True),
        patch("chroot_distro.commands.login.bindings._fs_supported", return_value=True),
        patch("os.path.isdir", return_value=False),
        patch("os.listdir", return_value=["usb1"]),
    ):
        specials = get_special_mounts("/fake/rootfs")

        # On Termux with support and USB OTG active, it should mount all specials
        fstypes = [s.fstype for s in specials]
        assert "devpts" in fstypes
        assert "usbfs" in fstypes
        assert "binfmt_misc" in fstypes
        assert "tmpfs" in fstypes


def test_get_bindings_isolated_linux():
    from chroot_distro.commands.login.bindings import get_bindings

    with patch("os.path.exists", return_value=True), patch("chroot_distro.commands.login.bindings.IS_TERMUX", False):
        binds, _ = get_bindings(
            rootfs="/fake/rootfs",
            minimal=False,
            isolated=True,
            shared_tmp=False,
            shared_display=False,
        )
        srcs = {src for src, _ in binds}
        assert "/proc" not in srcs
        assert "/tmp" not in srcs
        assert "/tmp/.X11-unix" not in srcs

        binds_tmp, _ = get_bindings(
            rootfs="/fake/rootfs",
            minimal=False,
            isolated=True,
            shared_tmp=True,
        )
        tmp_binds = [src for src, _ in binds_tmp if src == "/tmp"]
        assert len(tmp_binds) == 1


def test_get_bindings_minimal_linux():
    from chroot_distro.commands.login.bindings import get_bindings

    with (
        patch("os.path.exists", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
    ):
        binds, _ = get_bindings(
            rootfs="/fake/rootfs",
            minimal=True,
            isolated=False,
        )
        srcs = {src for src, _ in binds}
        assert "/tmp" not in srcs
        # /dev and /sys are fresh special mounts, never binds.
        assert "/dev" not in srcs
        assert "/proc" not in srcs
        assert "/sys" not in srcs
        assert binds == []


def test_get_bindings_shared_tmp_termux():
    from chroot_distro.commands.login.bindings import TERMUX_PREFIX, get_bindings

    # 1. Termux environment with shared_tmp=True, dist_type="normal"
    with patch("os.path.exists", return_value=True), patch("chroot_distro.commands.login.bindings.IS_TERMUX", True):
        binds, _ = get_bindings(rootfs="/fake/rootfs", shared_tmp=True, dist_type="normal")
        # Should map host TERMUX_PREFIX/tmp to container /tmp
        expected_src = f"{TERMUX_PREFIX}/tmp"
        expected_dst = "/fake/rootfs/tmp"
        assert (expected_src, expected_dst) in binds

    # 2. Termux environment with shared_display=True, dist_type="normal"
    with patch("os.path.exists", return_value=True), patch("chroot_distro.commands.login.bindings.IS_TERMUX", True):
        binds, _ = get_bindings(rootfs="/fake/rootfs", shared_display=True, dist_type="normal")
        # Should map host TERMUX_PREFIX/tmp/.X11-unix to container /tmp/.X11-unix
        expected_src = f"{TERMUX_PREFIX}/tmp/.X11-unix"
        expected_dst = "/fake/rootfs/tmp/.X11-unix"
        assert (expected_src, expected_dst) in binds


def test_get_bindings_termux_dist_type():
    from chroot_distro.commands.login.bindings import TERMUX_PREFIX, get_bindings

    with (
        patch("os.path.exists", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", True),
        patch("chroot_distro.commands.login.bindings.system_bindings", return_value=[("/system", "/system")]),
        patch("chroot_distro.commands.login.bindings.storage_bindings", return_value=[]),
        patch("chroot_distro.commands.login.bindings.dalvik_cache_bindings", return_value=[]),
        patch(
            "chroot_distro.commands.login.bindings.termux_app_bindings",
            return_value=[("/data/data/com.termux/cache", "/data/data/com.termux/cache")],
        ),
    ):
        binds, _ = get_bindings(rootfs="/fake/rootfs", minimal=False, isolated=False, dist_type="termux")
        srcs = {src for src, _ in binds}
        dsts = {dst for _, dst in binds}

        # Check that TERMUX_PREFIX and /data are skipped for termux-type containers
        assert f"/fake/rootfs{TERMUX_PREFIX}" not in dsts
        assert "/data" not in srcs

        # Check that system_bindings ARE included (needed for termux-exec to work on Android hosts)
        assert "/system" in srcs

        # Check that termux app cache bindings are skipped (termux-type has its own)
        assert "/data/data/com.termux/cache" not in srcs


def test_custom_bind_overrides_data_on_termux():
    """Custom --bind src:/data should override the system /data mount on Termux."""
    from chroot_distro.commands.login.bindings import get_bindings

    with (
        patch("os.path.exists", return_value=True),
        patch("os.path.isdir", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", True),
        patch("chroot_distro.commands.login.bindings.system_bindings", return_value=[]),
        patch("chroot_distro.commands.login.bindings.storage_bindings", return_value=[]),
        patch("chroot_distro.commands.login.bindings.dalvik_cache_bindings", return_value=[]),
        patch("chroot_distro.commands.login.bindings.termux_app_bindings", return_value=[]),
        patch("chroot_distro.commands.login.bindings.TERMUX_PREFIX", "/data/data/com.termux/files/usr"),
    ):
        binds, _ = get_bindings(
            rootfs="/fake/rootfs",
            minimal=False,
            isolated=False,
            custom_binds=["/home/user/matter-data:/data"],
        )
        # The user's custom bind should be present
        data_binds = [(src, dst) for src, dst in binds if dst == "/fake/rootfs/data"]
        assert len(data_binds) == 1
        assert data_binds[0][0] == "/home/user/matter-data"


def test_custom_bind_overrides_tmp_on_linux():
    """Custom --bind src:/tmp should override the system /tmp mount on Linux."""
    from chroot_distro.commands.login.bindings import get_bindings

    with (
        patch("os.path.exists", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
    ):
        binds, _ = get_bindings(
            rootfs="/fake/rootfs",
            minimal=False,
            isolated=False,
            custom_binds=["/my/tmp:/tmp"],
        )
        tmp_binds = [(src, dst) for src, dst in binds if dst == "/fake/rootfs/tmp"]
        assert len(tmp_binds) == 1
        assert tmp_binds[0][0] == "/my/tmp"


def test_custom_bind_blocks_dev():
    """Custom --bind src:/dev should be blocked (critical pseudo-filesystem)."""
    from chroot_distro.commands.login.bindings import get_bindings

    with (
        patch("os.path.exists", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
    ):
        binds, _ = get_bindings(
            rootfs="/fake/rootfs",
            minimal=False,
            isolated=False,
            custom_binds=["/my/dev:/dev"],
        )
        dev_binds = [(src, dst) for src, dst in binds if src == "/my/dev"]
        assert len(dev_binds) == 0
        # No system /dev bind exists either: /dev is a fresh tmpfs.
        sys_dev = [(src, dst) for src, dst in binds if src == "/dev"]
        assert len(sys_dev) == 0


def test_custom_bind_allows_a_single_device_node():
    """--bind /dev/ttyUSB0 is the --device equivalent: nodes under /dev are allowed."""
    from chroot_distro.commands.login.bindings import get_bindings

    with (
        patch("os.path.exists", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
    ):
        binds, _ = get_bindings(
            rootfs="/fake/rootfs",
            minimal=False,
            isolated=False,
            custom_binds=["/dev/ttyUSB0:/dev/ttyUSB0"],
        )
        assert ("/dev/ttyUSB0", "/fake/rootfs/dev/ttyUSB0") in binds


def test_custom_bind_blocks_proc():
    """Custom --bind src:/proc should be blocked (critical pseudo-filesystem)."""
    from chroot_distro.commands.login.bindings import get_bindings

    with (
        patch("os.path.exists", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
    ):
        binds, _ = get_bindings(
            rootfs="/fake/rootfs",
            minimal=False,
            isolated=False,
            custom_binds=["/my/proc:/proc"],
        )
        proc_binds = [(src, dst) for src, dst in binds if src == "/my/proc"]
        assert len(proc_binds) == 0


def test_custom_bind_skips_nonexistent_source(tmp_path):
    """Custom --bind with non-existent source path should be skipped."""
    from chroot_distro.commands.login.bindings import get_bindings

    nonexistent = str(tmp_path / "does_not_exist")

    with (
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
    ):
        binds, _ = get_bindings(
            rootfs="/fake/rootfs",
            minimal=False,
            isolated=False,
            custom_binds=[f"{nonexistent}:/mnt/data"],
        )
        custom = [(src, dst) for src, dst in binds if src == nonexistent]
        assert len(custom) == 0


def test_custom_bind_no_conflict_passes_through():
    """Custom --bind to a non-conflicting path should work normally."""
    from chroot_distro.commands.login.bindings import get_bindings

    with (
        patch("os.path.exists", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
    ):
        binds, _ = get_bindings(
            rootfs="/fake/rootfs",
            minimal=False,
            isolated=False,
            custom_binds=["/host/mydir:/mnt/mydir"],
        )
        custom = [(src, dst) for src, dst in binds if src == "/host/mydir"]
        assert len(custom) == 1
        assert custom[0][1] == "/fake/rootfs/mnt/mydir"


def test_custom_bind_removes_nested_system_binds_on_termux():
    """Custom --bind src:/data should remove all default system binds nested under /data on Termux."""
    from chroot_distro.commands.login.bindings import get_bindings

    with (
        patch("os.path.exists", return_value=True),
        patch("os.path.isdir", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", True),
        patch("chroot_distro.commands.login.bindings.system_bindings", return_value=[]),
        patch("chroot_distro.commands.login.bindings.storage_bindings", return_value=[]),
        patch(
            "chroot_distro.commands.login.bindings.dalvik_cache_bindings",
            return_value=[
                ("/data/dalvik-cache", "/data/dalvik-cache"),
                (
                    "/data/misc/apexdata/com.android.art/dalvik-cache",
                    "/data/misc/apexdata/com.android.art/dalvik-cache",
                ),
            ],
        ),
        patch("chroot_distro.commands.login.bindings.termux_app_bindings", return_value=[]),
        patch("chroot_distro.commands.login.bindings.TERMUX_PREFIX", "/data/data/com.termux/files/usr"),
    ):
        binds, _ = get_bindings(
            rootfs="/fake/rootfs",
            minimal=False,
            isolated=False,
            custom_binds=["/home/user/matter-data:/data"],
        )
        # Verify the main custom bind is present
        data_binds = [(src, dst) for src, dst in binds if dst == "/fake/rootfs/data"]
        assert len(data_binds) == 1
        assert data_binds[0][0] == "/home/user/matter-data"

        # Verify that nested binds are removed
        nested_binds = [dst for src, dst in binds if dst.startswith("/fake/rootfs/data/")]
        assert len(nested_binds) == 0


def test_resolve_rootfs_path_basic(tmp_path):
    from chroot_distro.commands.login.passwd import resolve_rootfs_path

    rootfs = tmp_path / "rootfs"
    rootfs.mkdir()

    # Case 1: Simple existing file path
    etc = rootfs / "etc"
    etc.mkdir()
    passwd = etc / "passwd"
    passwd.touch()

    res = resolve_rootfs_path(str(rootfs), "/etc/passwd")
    assert res == os.path.realpath(str(passwd))

    # Case 2: Simple non-existing path
    res2 = resolve_rootfs_path(str(rootfs), "/etc/nonexistent")
    assert res2 == os.path.join(os.path.realpath(str(rootfs)), "etc", "nonexistent")


def test_resolve_rootfs_path_symlinks(tmp_path):
    from chroot_distro.commands.login.passwd import resolve_rootfs_path

    rootfs = tmp_path / "rootfs"
    rootfs.mkdir()

    # Setup directories
    (rootfs / "usr" / "bin").mkdir(parents=True)
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "etc").mkdir(parents=True)

    # 1. Relative symlink to non-existing target (broken symlink)
    # Target of symlink system is relative: data/data/com.termux/files/usr/opt/aosp
    os.symlink("data/data/com.termux/files/usr/opt/aosp", rootfs / "system")
    res = resolve_rootfs_path(str(rootfs), "/system")
    # Should resolve to: <rootfs>/data/data/com.termux/files/usr/opt/aosp
    expected = os.path.join(os.path.realpath(str(rootfs)), "data", "data", "com.termux", "files", "usr", "opt", "aosp")
    assert res == expected

    # 2. Relative symlink with `..` that tries to escape rootfs
    # /etc/badlink -> ../../../etc/passwd (should remain inside rootfs/etc/passwd)
    (rootfs / "etc" / "passwd").touch()
    os.symlink("../../../etc/passwd", rootfs / "etc" / "badlink")
    res2 = resolve_rootfs_path(str(rootfs), "/etc/badlink")
    expected2 = os.path.join(os.path.realpath(str(rootfs)), "etc", "passwd")
    assert res2 == expected2

    # 3. Absolute symlink in rootfs (jail-locked)
    # /bin/sh -> /usr/bin/bash (should resolve to <rootfs>/usr/bin/bash)
    os.symlink("/usr/bin/bash", rootfs / "bin" / "sh")
    res3 = resolve_rootfs_path(str(rootfs), "/bin/sh")
    expected3 = os.path.join(os.path.realpath(str(rootfs)), "usr", "bin", "bash")
    assert res3 == expected3

    # 4. Nested symlinks
    # /usr/bin/python -> python3 -> python3.10
    # python3.10 doesn't exist.
    os.symlink("python3", rootfs / "usr" / "bin" / "python")
    os.symlink("python3.10", rootfs / "usr" / "bin" / "python3")
    res4 = resolve_rootfs_path(str(rootfs), "/usr/bin/python")
    expected4 = os.path.join(os.path.realpath(str(rootfs)), "usr", "bin", "python3.10")
    assert res4 == expected4


def test_get_bindings_max_isolation_binds_nothing():
    """--isolated (max_isolation) must produce zero host bind mounts so the
    container has no host path to traverse (e.g. via chroot /proc/1/root)."""
    from chroot_distro.commands.login.bindings import get_bindings

    with (
        patch("os.path.exists", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
    ):
        binds, rslave = get_bindings(
            rootfs="/fake/rootfs",
            minimal=False,
            isolated=True,
            max_isolation=True,
            use_namespaces=True,
            shared_home=True,
            shared_tmp=True,
            shared_display=True,
            custom_binds=["/host/x:/mnt/x"],
        )
        assert binds == []
        assert rslave == []


def test_get_bindings_default_does_not_bind_host_pseudo_filesystems():
    """Default (no-flag) mode binds no host pseudo-filesystems: fresh procfs,
    tmpfs /dev and sysfs are mounted by get_special_mounts() instead."""
    from chroot_distro.commands.login.bindings import get_bindings

    with (
        patch("os.path.exists", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
    ):
        binds, _rslave = get_bindings(
            rootfs="/fake/rootfs",
            minimal=False,
            isolated=False,
            use_namespaces=False,
        )
    sources = {src for src, _dst in binds}
    assert "/proc" not in sources
    assert "/dev" not in sources
    assert "/sys" not in sources


def test_special_mounts_default_mode_mounts_fresh_procfs():
    """Even in the default (non-isolated, no-namespace) mode a fresh procfs is
    now mounted, with no hidepid hardening (that is max-isolation only)."""
    from chroot_distro.commands.login.bindings import get_special_mounts

    with (
        patch("os.path.exists", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
        patch("chroot_distro.commands.login.bindings._fs_supported", return_value=True),
    ):
        specials = get_special_mounts("/fake/rootfs", isolated=False, max_isolation=False)

    proc = [s for s in specials if s.fstype == "proc" and s.target == "/proc"]
    assert len(proc) == 1
    assert proc[0].optional is False
    assert "hidepid" not in proc[0].options


def test_special_mounts_max_isolation_fresh_pseudo_fs():
    """Under max isolation, get_special_mounts must synthesise a fresh /dev
    tmpfs, a read-only sysfs, a fresh procfs and a fresh /dev/shm."""
    from chroot_distro.commands.login.bindings import get_special_mounts

    with (
        patch("os.path.exists", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
        patch("chroot_distro.commands.login.bindings._fs_supported", return_value=True),
    ):
        specials = get_special_mounts("/fake/rootfs", isolated=True, max_isolation=True)

    dev = [s for s in specials if s.fstype == "tmpfs" and s.target == "/dev"]
    assert len(dev) == 1
    assert dev[0].optional is False

    sysfs = [s for s in specials if s.fstype == "sysfs" and s.target == "/sys"]
    assert len(sysfs) == 1
    assert "ro" in sysfs[0].options

    proc = [s for s in specials if s.fstype == "proc" and s.target == "/proc"]
    assert len(proc) == 1
    assert proc[0].optional is False

    shm = [s for s in specials if s.fstype == "tmpfs" and s.target == "/dev/shm"]
    assert len(shm) == 1


def test_holder_live_ns_flags_drops_unopenable_ipc_at_call_time():
    """A namespace whose ns file is unopenable right now must be dropped, but
    the essential mount namespace is always kept."""
    from chroot_distro.helpers import namespace as ns
    from chroot_distro.syscalls import nsenter
    from chroot_distro.syscalls._constants import CLONE_NEWIPC, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUTS

    holder = ns.NamespaceHolder(
        pid=4321,
        ns_flags=CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWPID,
        container_name="debian",
    )

    def fake_open(path, *a, **k):
        if path.endswith("/ns/ipc"):
            raise OSError(2, "No such file or directory")
        return 5

    with patch.object(nsenter.os, "open", side_effect=fake_open), patch.object(nsenter.os, "close"):
        live = holder._live_ns_flags()

    assert not live & CLONE_NEWIPC
    assert live & CLONE_NEWNS
    assert live & CLONE_NEWPID and live & CLONE_NEWUTS


def test_holder_live_ns_flags_keeps_mount_even_if_unopenable():
    from chroot_distro.helpers import namespace as ns
    from chroot_distro.syscalls import nsenter
    from chroot_distro.syscalls._constants import CLONE_NEWNS

    holder = ns.NamespaceHolder(
        pid=1,
        ns_flags=CLONE_NEWNS,
        container_name="x",
    )
    with patch.object(nsenter.os, "open", side_effect=OSError(2, "nope")):
        assert holder._live_ns_flags() & CLONE_NEWNS


def test_special_mounts_max_isolation_proc_hidepid():
    """The fresh procfs under max isolation must be hardened with hidepid=2."""
    from chroot_distro.commands.login.bindings import get_special_mounts

    with (
        patch("os.path.exists", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
        patch("chroot_distro.commands.login.bindings._fs_supported", return_value=True),
    ):
        specials = get_special_mounts("/fake/rootfs", isolated=True, max_isolation=True)
    proc = [s for s in specials if s.fstype == "proc"][0]
    assert "hidepid=2" in proc.options


def test_special_mounts_generic_hardening_in_default_mode():
    """nosuid,nodev,noexec are plain VFS flags applied in every mode, not only
    under --isolated: /proc and devpts carry them even in the default login.

    /dev/shm is only synthesised when the host lacks one, so os.path.exists is
    told /dev/shm is missing to reach that branch here.
    """
    from chroot_distro.commands.login.bindings import get_special_mounts

    with (
        patch("os.path.exists", side_effect=lambda p: p != "/dev/shm"),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
        patch("chroot_distro.commands.login.bindings._fs_supported", return_value=True),
    ):
        specials = get_special_mounts("/fake/rootfs", isolated=False, max_isolation=False)

    proc = [s for s in specials if s.fstype == "proc"][0]
    for flag in ("nosuid", "nodev", "noexec"):
        assert flag in proc.options.split(",")

    devpts = [s for s in specials if s.fstype == "devpts"][0]
    assert "nosuid" in devpts.options.split(",")
    assert "noexec" in devpts.options.split(",")

    shm = [s for s in specials if s.target == "/dev/shm"][0]
    for flag in ("nosuid", "nodev", "noexec"):
        assert flag in shm.options.split(",")


def test_special_mounts_max_isolation_dev_tmpfs_nosuid():
    """The fresh /dev tmpfs under max isolation is mounted nosuid."""
    from chroot_distro.commands.login.bindings import get_special_mounts

    with (
        patch("os.path.exists", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
        patch("chroot_distro.commands.login.bindings._fs_supported", return_value=True),
    ):
        specials = get_special_mounts("/fake/rootfs", isolated=True, max_isolation=True)
    dev = [s for s in specials if s.fstype == "tmpfs" and s.target == "/dev"][0]
    assert "nosuid" in dev.options.split(",")


def test_default_dev_nodes_table():
    """The minimal device-node table must include the core character devices."""
    from chroot_distro.commands.login.bindings import DEFAULT_DEV_NODES

    names = {name for name, _maj, _min, _mode in DEFAULT_DEV_NODES}
    assert {"null", "zero", "tty", "random", "urandom", "full"} <= names
    # null is major 1, minor 3 by Linux convention.
    null = [n for n in DEFAULT_DEV_NODES if n[0] == "null"][0]
    assert null[1] == 1 and null[2] == 3


def test_special_mounts_default_mode_fresh_dev_and_sysfs():
    """Default mode gets the runc/moby set: fresh tmpfs /dev first, fresh
    read-only sysfs, and /dev/shm even when the host has one."""
    from chroot_distro.commands.login.bindings import get_special_mounts

    with (
        patch("os.path.exists", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
        patch("chroot_distro.commands.login.bindings._fs_supported", return_value=True),
    ):
        specials = get_special_mounts("/fake/rootfs")

    dev = specials[0]
    assert dev.fstype == "tmpfs" and dev.target == "/dev"
    assert "nosuid" in dev.options.split(",")

    sysfs = [s for s in specials if s.fstype == "sysfs"][0]
    for flag in ("ro", "nosuid", "nodev", "noexec"):
        assert flag in sysfs.options.split(",")

    shm = [s for s in specials if s.target == "/dev/shm"]
    assert len(shm) == 1


def test_resolve_rootfs_path_loop(tmp_path):
    import errno

    import pytest

    from chroot_distro.commands.login.passwd import resolve_rootfs_path

    rootfs = tmp_path / "rootfs"
    rootfs.mkdir()

    # Create a loop: /a -> /b -> /a
    os.symlink("/b", rootfs / "a")
    os.symlink("/a", rootfs / "b")

    with pytest.raises(OSError) as excinfo:
        resolve_rootfs_path(str(rootfs), "/a")
    assert excinfo.value.errno == errno.ELOOP


def test_translate_host_path_to_guest():
    from chroot_distro.commands.login import _translate_host_path_to_guest

    rootfs = "/var/lib/chroot-distro/ubuntu"

    # Test cases mapping (host_path, resolved_binds) -> expected_guest_path
    resolved_binds = [
        ("/dev", "/var/lib/chroot-distro/ubuntu/dev"),
        ("/sys", "/var/lib/chroot-distro/ubuntu/sys"),
        ("/home/sabamdarif", "/var/lib/chroot-distro/ubuntu/home/saba"),
        ("/home/sabamdarif/Documents/Github/chroot-distro", "/var/lib/chroot-distro/ubuntu/workspace"),
    ]

    # Exact match on longer/more specific bind mount
    assert (
        _translate_host_path_to_guest("/home/sabamdarif/Documents/Github/chroot-distro", rootfs, resolved_binds)
        == "/workspace"
    )

    # Subpath match under longer/more specific bind mount
    assert (
        _translate_host_path_to_guest("/home/sabamdarif/Documents/Github/chroot-distro/src", rootfs, resolved_binds)
        == "/workspace/src"
    )

    # Subpath match under less specific/home bind mount
    assert _translate_host_path_to_guest("/home/sabamdarif/Downloads", rootfs, resolved_binds) == "/home/saba/Downloads"

    # No match
    assert _translate_host_path_to_guest("/var/log", rootfs, resolved_binds) == "/var/log"

    # Exact match on home directory
    assert _translate_host_path_to_guest("/home/sabamdarif", rootfs, resolved_binds) == "/home/saba"


def test_resolve_override_flag_wins(monkeypatch):
    monkeypatch.setenv("CD_USER", "envuser")
    assert resolve_override("flaguser", "CD_USER") == "flaguser"


def test_resolve_override_falls_back_to_env(monkeypatch):
    monkeypatch.setenv("CD_USER", "envuser")
    assert resolve_override(None, "CD_USER") == "envuser"


def test_resolve_override_none_when_unset(monkeypatch):
    monkeypatch.delenv("CD_USER", raising=False)
    assert resolve_override(None, "CD_USER") is None


def test_resolve_override_blank_env_is_none(monkeypatch):
    monkeypatch.setenv("CD_WORKDIR", "   ")
    assert resolve_override(None, "CD_WORKDIR") is None


def test_read_cd_env_splits_lines_and_filters(monkeypatch):
    monkeypatch.setenv("CD_ENV", "FOO=bar\nBAZ=qux\nnoequals\n  SPACED=1  ")
    assert read_cd_env() == ["FOO=bar", "BAZ=qux", "SPACED=1"]


def test_read_cd_env_empty_when_unset(monkeypatch):
    monkeypatch.delenv("CD_ENV", raising=False)
    assert read_cd_env() == []


def test_user_env_beats_every_derived_value(monkeypatch):
    """--env / CD_ENV entries are layered last, so nothing computed wins."""
    from chroot_distro.commands.login import _build_normal_env

    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setenv("COLORTERM", "truecolor")
    env = _build_normal_env(
        "/fake/rootfs",
        [],
        "root",
        "/root",
        ["PATH=/opt/bin:/usr/bin", "HOME=/srv", "USER=deploy", "TERM=foo-term", "COLORTERM=none"],
        minimal=False,
        isolated=False,
    )
    assert env["PATH"] == "/opt/bin:/usr/bin"
    assert env["HOME"] == "/srv"
    assert env["USER"] == "deploy"
    assert env["TERM"] == "foo-term"
    assert env["COLORTERM"] == "none"


def test_user_env_beats_derived_values_in_termux_container(monkeypatch):
    from chroot_distro.commands.login import _build_termux_env

    monkeypatch.setenv("TERM", "xterm-256color")
    env = _build_termux_env(
        "/fake/rootfs",
        [],
        ["PATH=/opt/bin", "HOME=/srv", "LANG=C"],
        minimal=False,
        isolated=False,
    )
    assert env["PATH"] == "/opt/bin"
    assert env["HOME"] == "/srv"
    assert env["LANG"] == "C"


@pytest.fixture
def profile_root(tmp_path, monkeypatch):
    rootfs = tmp_path / "rootfs"
    rootfs.mkdir()
    monkeypatch.setattr(dirfd, "_mount_id", lambda fd: 1)
    root_fd = dirfd.opendir(str(rootfs))
    try:
        yield rootfs, root_fd
    finally:
        os.close(root_fd)


def test_inject_env_profile_reexports_requested_keys(profile_root):
    """A login shell sources /etc/profile, which resets PATH; profile.d wins."""
    from chroot_distro.commands.login.env import inject_env_profile

    rootfs, root_fd = profile_root
    (rootfs / "etc" / "profile.d").mkdir(parents=True)
    inject_env_profile(
        root_fd,
        {"PATH": "/opt/bin", "HOME": "/srv", "HOSTNAME": "debian"},
        force_keys={"PATH"},
    )
    content = (rootfs / "etc" / "profile.d" / "chroot-profile.sh").read_text()
    assert "export PATH='/opt/bin'" in content
    assert "export HOSTNAME='debian'" in content
    # HOME was not requested by the caller: it stays the session's own value.
    assert "HOME" not in content


def test_inject_env_profile_skips_secret_values(profile_root):
    from chroot_distro.commands.login.env import inject_env_profile

    rootfs, root_fd = profile_root
    (rootfs / "etc" / "profile.d").mkdir(parents=True)
    inject_env_profile(
        root_fd,
        {"GITHUB_TOKEN": "s3cret", "PATH": "/opt/bin"},
        force_keys={"GITHUB_TOKEN", "PATH"},
    )
    content = (rootfs / "etc" / "profile.d" / "chroot-profile.sh").read_text()
    assert "s3cret" not in content
    assert "export PATH='/opt/bin'" in content


def test_inject_env_profile_clears_stale_snippet(profile_root):
    """A later session without --env must not inherit the previous one's."""
    from chroot_distro.commands.login.env import inject_env_profile

    rootfs, root_fd = profile_root
    profile_d = rootfs / "etc" / "profile.d"
    profile_d.mkdir(parents=True)
    snippet = profile_d / "chroot-profile.sh"
    snippet.write_text("export PATH='/opt/bin'\n")
    inject_env_profile(root_fd, {})
    assert not snippet.exists()


def test_inject_env_profile_uses_guest_prefix(profile_root):
    from chroot_distro.commands.login import TERMUX_PREFIX
    from chroot_distro.commands.login.env import inject_env_profile

    rootfs, root_fd = profile_root
    profile_d = rootfs / TERMUX_PREFIX.lstrip("/") / "etc" / "profile.d"
    profile_d.mkdir(parents=True)
    inject_env_profile(
        root_fd,
        {"PATH": "/opt/bin"},
        force_keys={"PATH"},
        guest_prefix=TERMUX_PREFIX,
    )
    assert "export PATH='/opt/bin'" in (profile_d / "chroot-profile.sh").read_text()


def test_persistable_env_skips_secrets_and_malformed_names():
    from chroot_distro.commands.login.env import persistable_env

    assert persistable_env(
        [
            "FOO=bar",
            "EMPTY=",
            "GITHUB_TOKEN=abc",
            "MY_API_KEY=abc",
            "not a name=x",
            "NOEQUALS",
        ]
    ) == {"FOO": "bar", "EMPTY": ""}


def test_inherited_env_entries_skips_bad_keys_and_types():
    from chroot_distro.commands.login.env import inherited_env_entries

    assert inherited_env_entries({"FOO": "bar", "bad name": "x", "N": 1}) == ["FOO=bar"]
    assert inherited_env_entries(None) == []
    assert inherited_env_entries(["FOO=bar"]) == []


def test_legacy_running_session_cannot_supply_unauthenticated_mount_options(session_setup):
    from chroot_distro.exceptions import ChrootDistroError

    login, args, data = session_setup
    data.mkdir(parents=True)
    (data / "mount_opts.json").write_text(json.dumps({"custom_env": {"BAD": "forged"}, "shared_home": True}))
    login.session.get_active_chroot_pids.return_value = [123]
    with pytest.raises(ChrootDistroError, match="untracked guest processes"):
        login._command_login_inner_once("demo", args)
    login.chroot_and_run.assert_not_called()
    login.mount_manager.unmount_all.assert_not_called()


def test_special_mounts_skips_binfmt_under_a_user_namespace():
    from chroot_distro.commands.login.bindings import get_special_mounts

    with (
        patch("chroot_distro.commands.login.bindings._fs_supported", return_value=True),
        patch("os.path.exists", return_value=True),
    ):
        plain = get_special_mounts("/fake/rootfs")
        userns = get_special_mounts("/fake/rootfs", use_userns=True)

    # A fresh instance inside the userns would be empty, shadowing the host's
    # entries that an unmounted one inherits instead.
    assert "binfmt_misc" in [sm.fstype for sm in plain]
    assert "binfmt_misc" not in [sm.fstype for sm in userns]


def _aarch64_rootfs(tmp_path):
    """A rootfs whose own /bin/sh reports EM_AARCH64, the way a real one would."""
    import struct

    header = bytearray(20)
    header[:4] = b"\x7fELF"
    header[4] = 2  # EI_CLASS: 64-bit
    header[5:7] = bytes((1, 1))
    header[16] = 3
    struct.pack_into("<H", header, 18, 183)  # EM_AARCH64
    rootfs = tmp_path / "rootfs"
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "bin" / "sh").write_bytes(bytes(header))
    return rootfs


def test_ensure_guest_arch_runnable_registers_a_handler_for_a_foreign_image(tmp_path):
    import json

    from chroot_distro.commands.login import _ensure_guest_arch_runnable

    (tmp_path / "manifest.json").write_text(json.dumps({"arch": "arm64"}))
    with (
        patch("chroot_distro.arch.get_device_cpu_arch", return_value="x86_64"),
        patch(
            "chroot_distro.helpers.binfmt.ensure_handler",
            return_value=("/usr/bin/qemu-aarch64-static", ""),
        ) as ensure,
        patch("chroot_distro.commands.login.warn") as warned,
    ):
        _ensure_guest_arch_runnable(str(tmp_path), str(tmp_path / "empty-rootfs"))

    ensure.assert_called_once_with("aarch64")
    warned.assert_not_called()


def test_ensure_guest_arch_runnable_only_warns_when_the_manifest_alone_says_foreign(tmp_path):
    import json

    from chroot_distro.commands.login import _ensure_guest_arch_runnable

    (tmp_path / "manifest.json").write_text(json.dumps({"arch": "arm64"}))
    with (
        patch("chroot_distro.arch.get_device_cpu_arch", return_value="x86_64"),
        patch("chroot_distro.helpers.binfmt.ensure_handler", return_value=(None, "no QEMU for it")),
        patch("chroot_distro.commands.login.warn") as warned,
    ):
        # No SystemExit: a manifest can name a platform its files do not match.
        _ensure_guest_arch_runnable(str(tmp_path), str(tmp_path / "empty-rootfs"))

    assert "no QEMU for it" in warned.call_args[0][0]


def test_ensure_guest_arch_runnable_refuses_when_the_rootfs_confirms_it(tmp_path):
    import pytest

    from chroot_distro.commands.login import _ensure_guest_arch_runnable

    rootfs = _aarch64_rootfs(tmp_path)
    with (
        patch("chroot_distro.arch.get_device_cpu_arch", return_value="x86_64"),
        patch("chroot_distro.helpers.binfmt.ensure_handler", return_value=(None, "no QEMU for it")),
        patch("chroot_distro.commands.login.crit_error") as errored,
        pytest.raises(SystemExit) as exit_info,
    ):
        _ensure_guest_arch_runnable(str(tmp_path), str(rootfs))

    assert exit_info.value.code == 1
    assert "cannot execute" in errored.call_args[0][0]


def test_ensure_guest_arch_runnable_uses_the_rootfs_when_there_is_no_manifest(tmp_path):
    from chroot_distro.commands.login import _ensure_guest_arch_runnable

    rootfs = _aarch64_rootfs(tmp_path)
    with (
        patch("chroot_distro.arch.get_device_cpu_arch", return_value="x86_64"),
        patch(
            "chroot_distro.helpers.binfmt.ensure_handler",
            return_value=("/usr/bin/qemu-aarch64-static", ""),
        ) as ensure,
    ):
        _ensure_guest_arch_runnable(str(tmp_path), str(rootfs))

    ensure.assert_called_once_with("aarch64")


def test_ensure_guest_arch_runnable_stays_quiet_for_a_32bit_guest_on_a_64bit_host(tmp_path):
    import json

    from chroot_distro.commands.login import _ensure_guest_arch_runnable

    (tmp_path / "manifest.json").write_text(json.dumps({"arch": "386"}))
    with (
        patch("chroot_distro.arch.get_device_cpu_arch", return_value="x86_64"),
        patch("chroot_distro.arch.supports_32bit", return_value=True),
        patch("chroot_distro.helpers.binfmt.ensure_handler") as ensure,
        patch("chroot_distro.commands.login.warn") as warned,
    ):
        _ensure_guest_arch_runnable(str(tmp_path), str(tmp_path / "empty-rootfs"))

    ensure.assert_not_called()
    warned.assert_not_called()


def test_read_manifest_arch_reads_the_top_level_field(tmp_path):
    (tmp_path / "manifest.json").write_text(json.dumps({"arch": "arm64", "image_config": {"architecture": "amd64"}}))
    assert read_manifest_arch(str(tmp_path)) == "aarch64"


def test_read_manifest_arch_falls_back_to_the_image_config(tmp_path):
    (tmp_path / "manifest.json").write_text(json.dumps({"image_config": {"architecture": "amd64"}}))
    assert read_manifest_arch(str(tmp_path)) == "x86_64"


def test_read_manifest_arch_without_a_claim_is_empty(tmp_path):
    (tmp_path / "manifest.json").write_text(json.dumps({"image_config": {}}))
    assert read_manifest_arch(str(tmp_path)) == ""
    assert read_manifest_arch(str(tmp_path / "missing")) == ""


def test_read_manifest_arch_ignores_a_field_of_another_type(tmp_path):
    # manifest.json is a document the build wrote but only half chose, so a
    # non-string arch must read as no claim rather than reach normalize_arch.
    (tmp_path / "manifest.json").write_text(json.dumps({"arch": 5}))
    assert read_manifest_arch(str(tmp_path)) == ""
    (tmp_path / "manifest.json").write_text(json.dumps(["not", "an", "object"]))
    assert read_manifest_arch(str(tmp_path)) == ""


@pytest.mark.parametrize("bad_env", [5, "A=B", ["=value"], [5], ["A=broken\x00"]])
def test_login_rejects_malformed_environment_before_setup(session_setup, bad_env):
    from chroot_distro.exceptions import ChrootDistroError

    login, args, state = session_setup
    manifest = Path(login.container_dir("demo")) / "manifest.json"
    manifest.write_text(json.dumps({"image_config": {"config": {"Env": bad_env}}}))
    with pytest.raises(ChrootDistroError, match="Env"):
        login._command_login_inner_once("demo", args)
    assert not state.exists()
    login.mount_manager.unmount_all.assert_not_called()


def test_run_ignores_guest_shell_and_uses_numeric_root_default(session_setup):
    login, args, _ = session_setup
    root = Path(login.container_rootfs("demo"))
    (root / "bin/sh").chmod(0o644)
    (root / "etc").mkdir()
    (root / "etc/passwd").write_text("guest:x:1000:1000::/:/no-shell\n")
    args._run_inner = ["/bin/true", "two words"]
    login._command_login_inner_once("demo", args)
    assert login.chroot_and_run.call_args.args[1] == ["/bin/true", "two words"]
    assert login.chroot_and_run.call_args.kwargs["uid"] == 0


def test_login_rejects_nonexecutable_passwd_shell_and_uses_image_fallback(session_setup):
    login, args, _ = session_setup
    root = Path(login.container_rootfs("demo"))
    (root / "bin/sh").chmod(0o644)
    (root / "bin/fallback").touch(mode=0o755)
    manifest = root.parent / "manifest.json"
    manifest.write_text(json.dumps({"image_config": {"config": {"Shell": ["/bin/fallback", "-c"]}}}))
    args.login_cmd = ["program", "two words"]
    login._command_login_inner_once("demo", args)
    assert login.chroot_and_run.call_args.args[1] == ["/bin/fallback", "-c", "program 'two words'"]


def test_termux_run_keeps_path_override_out_of_persistent_profile(session_setup, monkeypatch):
    login, args, _ = session_setup
    monkeypatch.setattr(login, "IS_TERMUX", True)
    root = Path(login.container_rootfs("demo"))
    profile_dir = root / "etc/profile.d"
    profile_dir.mkdir(parents=True)
    profile = profile_dir / "chroot-profile.sh"
    profile.write_text("# existing login profile\n")
    args._run_inner = ["/bin/sh"]
    args.env = ["PATH=", "EXAMPLE=value"]
    login._command_login_inner_once("demo", args)
    guest_env = login.chroot_and_run.call_args.kwargs["env"]
    assert guest_env["PATH"] == ""
    assert guest_env["EXAMPLE"] == "value"
    assert profile.read_text() == "# existing login profile\n"


@pytest.mark.parametrize(("image_path", "override", "bind", "expected"), [
    (None, None, "auto", "/usr/lib/wsl/lib"),
    ("/image/lib", None, "auto", "/image/lib:/usr/lib/wsl/lib"),
    ("/usr/lib/wsl/lib", None, "auto", "/usr/lib/wsl/lib"),
    ("/image/lib", "", "auto", ""),
    ("/image/lib", None, "override", "/image/lib"),
    (None, None, "none", None),
])
def test_wsl_loader_path_follows_automatic_binds(session_setup, monkeypatch, image_path, override, bind, expected):
    login, args, _ = session_setup
    root = Path(login.container_rootfs("demo"))
    image_env = [] if image_path is None else [f"LD_LIBRARY_PATH={image_path}"]
    (root.parent / "manifest.json").write_text(json.dumps({"image_config": {"config": {"Env": image_env}}}))
    if override is not None:
        args.env = [f"LD_LIBRARY_PATH={override}"]

    source = login.WSL_LIB_ROOT if bind == "auto" else "/another/wsl"
    binds = [(source, str(root / "usr/lib/wsl"))] if bind != "none" else []
    monkeypatch.setattr(login, "detect_nvidia_gpu", Mock(return_value=True))
    monkeypatch.setattr(login, "is_wsl", Mock(return_value=True))
    monkeypatch.setattr(login, "setup_ldconfig_for_wsl", Mock())
    monkeypatch.setattr(login.bindings, "get_bindings", Mock(return_value=(binds, [])))
    login.isolation.apply_bind_mounts.side_effect = lambda _, pairs, **kwargs: [target for _, target in pairs]

    login._command_login_inner_once("demo", args)

    env = login.chroot_and_run.call_args.kwargs["env"]
    assert env.get("LD_LIBRARY_PATH") == expected
    assert login.setup_ldconfig_for_wsl.called == (bind == "auto")
    assert login.bindings.get_bindings.call_args.kwargs["nvidia_integration"]


def test_first_namespaced_run_joins_the_parked_holder(session_setup, monkeypatch):
    login, args, _ = session_setup
    args._run_inner = ["/bin/sh", "-c", "exit 42"]
    login.namespace.should_use_namespaces.return_value = True
    holder = SimpleNamespace(pid=1234, record=None, ns_flags=0, _live_ns_flags=lambda: login.namespace.CLONE_NEWPID)
    acquire = Mock(return_value=holder)
    monkeypatch.setattr(login.namespace, "acquire_holder", acquire)
    monkeypatch.setattr(login.namespace, "release_holder", Mock())
    monkeypatch.setattr(login.isolation, "finalize_holder", Mock())
    login.enter_and_run_with_pty.return_value = 42

    with pytest.raises(SystemExit) as exc:
        login._command_login_inner_once("demo", args)
    assert exc.value.code == 42
    assert acquire.call_args.kwargs == {"rootfs": None, "state_fd": ANY, "target_rootfs": login.container_rootfs("demo")}
    assert login.enter_and_run_with_pty.call_args.args == (1234, login.namespace.CLONE_NEWPID, args._run_inner)
    login.chroot_and_run.assert_not_called()


def test_minimal_refuses_environment_maximum_isolation_before_setup(session_setup, monkeypatch):
    from chroot_distro.exceptions import ChrootDistroError

    login, args, data = session_setup
    monkeypatch.setenv("CD_USE_ISOLATION", "1")
    args.minimal = True

    with pytest.raises(ChrootDistroError, match="--minimal cannot"):
        login._command_login_inner_once("demo", args)
    login._ensure_guest_arch_runnable.assert_not_called()
    login.isolation.apply_special_mounts.assert_not_called()
    assert not (data / "isolation.mode").exists()


def test_maximum_sharing_restrictions_survive_mount_namespace_refusal(session_setup, monkeypatch):
    login, args, _ = session_setup
    args.isolated = True
    args.bind = ["/outside:/inside"]
    args.shared_home = True
    login.namespace.should_use_namespaces.return_value = True
    login.isolation.probe_isolation.return_value = SimpleNamespace(missing_mandatory=True)
    get_binds = Mock(return_value=([], []))
    monkeypatch.setattr(login.bindings, "get_bindings", get_binds)

    login._command_login_inner_once("demo", args)

    assert get_binds.call_args.kwargs["max_isolation"] is True
    assert get_binds.call_args.kwargs["shared_home"] is False
    assert get_binds.call_args.kwargs["resolved_custom_binds"] == {}
    assert login.isolation.apply_special_mounts.call_args.args[1] is None
    assert login.isolation.apply_special_mounts.call_args.kwargs["max_isolation"] is True


def test_native_guest_elf_overrides_foreign_manifest(tmp_path):
    from chroot_distro.commands import login

    root = _aarch64_rootfs(tmp_path)
    with (
        patch("chroot_distro.arch.get_device_cpu_arch", return_value="aarch64"),
        patch("chroot_distro.helpers.binfmt.ensure_handler") as ensure,
    ):
        login._ensure_guest_arch_runnable(str(tmp_path), str(root), claimed_arch="x86_64")
    ensure.assert_not_called()


def test_disabled_dispatcher_refuses_foreign_login(tmp_path, monkeypatch):
    from chroot_distro.commands import login
    from chroot_distro.helpers import binfmt

    monkeypatch.setattr(binfmt, "BINFMT_DIR", str(tmp_path))
    monkeypatch.setattr("chroot_distro.arch.get_device_cpu_arch", lambda: "x86_64")
    (tmp_path / "status").write_text("disabled\n")
    with pytest.raises(SystemExit), patch.object(login, "crit_error") as report:
        login._ensure_guest_arch_runnable(str(tmp_path), str(_aarch64_rootfs(tmp_path)))
    assert "binfmt_misc is disabled" in report.call_args.args[0]


@pytest.mark.parametrize("mode", ["normal", "minimal", "isolated", "termux-host", "termux-guest", "emulated"])
def test_gpu_probe_runs_only_for_native_linux_guests(session_setup, monkeypatch, mode):
    login, args, _ = session_setup
    args.minimal = mode == "minimal"
    args.isolated = mode == "isolated"
    monkeypatch.setattr(login, "IS_TERMUX", mode == "termux-host")
    if mode == "termux-guest":
        monkeypatch.setattr(login, "_detect_dist_type", lambda _: "termux")
    if mode == "emulated":
        login._ensure_guest_arch_runnable.return_value = "foreign-test"
    if mode == "termux-guest":
        monkeypatch.setattr(login, "_termux_guest_identity", lambda _: ("0", "0", []))
    login._command_login_inner_once("demo", args)
    assert login.detect_nvidia_gpu.called == (mode == "normal")


@pytest.mark.parametrize(("shared_display", "override", "expected"), [
    (True, None, ":12"),
    (True, ":19", ":19"),
    (True, "", ""),
    (False, None, None),
])
def test_termux_display_env_precedence(session_setup, monkeypatch, shared_display, override, expected):
    login, args, _ = session_setup
    monkeypatch.setattr(login, "IS_TERMUX", True)
    monkeypatch.setattr(login, "resolve_display_env", Mock(side_effect=lambda overrides, **kwargs: login.DisplaySetup(
        env={"DISPLAY": ":12"} if "DISPLAY" not in overrides else {},
    )))
    args.shared_display = shared_display
    args.shared_tmp = True
    args.env = [f"DISPLAY={override}"] if override is not None else []
    login._command_login_inner_once("demo", args)
    env = login.chroot_and_run.call_args.kwargs["env"]
    assert env.get("DISPLAY") == expected
    assert env["PULSE_SERVER"] == "127.0.0.1"


def test_explicit_xauthority_stays_in_guest_env(session_setup, monkeypatch):
    login, args, _ = session_setup
    monkeypatch.setattr(login, "resolve_display_env", Mock(return_value=login.DisplaySetup(env={"DISPLAY": ":4"})))
    monkeypatch.setattr(login, "read_display_cookie", Mock())
    monkeypatch.setattr(login, "provision_guest_xauthority", Mock())
    args.shared_display = True
    args.env = ["XAUTHORITY=/guest/cookie"]
    login._command_login_inner_once("demo", args)
    assert "XAUTHORITY" in login.resolve_display_env.call_args.args[0]
    assert login.chroot_and_run.call_args.kwargs["env"]["XAUTHORITY"] == "/guest/cookie"
    login.read_display_cookie.assert_not_called()
    login.provision_guest_xauthority.assert_not_called()


def test_explicit_local_display_looks_up_its_own_cookie(session_setup, monkeypatch):
    login, args, _ = session_setup
    monkeypatch.setattr(login, "IS_TERMUX", False)
    monkeypatch.setattr(login, "resolve_display_env", Mock(return_value=login.DisplaySetup(runtime_source="/desktop")))
    monkeypatch.setattr(login, "resolve_host_x11_env", Mock(return_value={"XAUTHORITY": "/desktop/auth"}))
    monkeypatch.setattr(login, "read_display_cookie", Mock(return_value=[]))
    args.shared_display = True
    args.env = ["DISPLAY=:8"]
    login._command_login_inner_once("demo", args)
    login.resolve_host_x11_env.assert_called_once_with("/desktop", display=":8")
    login.read_display_cookie.assert_called_once_with("/desktop/auth", "/desktop", ":8")
