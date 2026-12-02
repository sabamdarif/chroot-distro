"""Session authority remains outside the guest-visible runtime tree."""

import errno
import fcntl
import json
import os
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from types import SimpleNamespace

import pytest

from chroot_distro import paths
from chroot_distro.atomic import atomic_write
from chroot_distro.exceptions import ChrootDistroError, InvalidNameError
from chroot_distro.helpers import holder_state, session, session_registry


@pytest.fixture
def store(tmp_path, monkeypatch):
    runtime = tmp_path / "xdg" / "chroot-distro"
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(runtime))
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(runtime / "containers"))
    monkeypatch.setattr(paths, "IS_TERMUX", False)
    (runtime / "containers/box/rootfs").mkdir(parents=True)
    data = runtime / "data" / "box"
    data.mkdir(parents=True)
    return data


def options(**updates):
    return {
        "shared_display": False, "shared_home": False, "shared_tmp": False,
        "use_namespaces": False, "isolated": False, "minimal": False, "host_dev": False,
        "custom_binds": [], "custom_env": {}, **updates,
    }


def test_legacy_regular_file_cannot_supply_options(store):
    forged = options(shared_home=True, custom_binds=["/outside:/guest"], custom_env={"X": "forged"})
    (store / "mount_opts.json").write_text(json.dumps(forged))
    (store / "sessions").write_text("50")
    with session.lock("box") as fd:
        assert session.load_mount_state("box", fd) is None
        assert session.live_sessions("box", fd, None) == []
    assert json.loads((store / "mount_opts.json").read_text()) == forged


@pytest.mark.parametrize("entry", ["sessions.lock", "sessions", "mount_opts.json"])
@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_protected_session_state_ignores_legacy_links(store, tmp_path, entry, kind, make_hardlink):
    victim = tmp_path / "host"
    victim.write_text("KEEP")
    planted = store / entry
    if kind == "symlink":
        planted.symlink_to(victim)
    else:
        make_hardlink(victim, planted)
    state = session.MountState("a" * 32, None, options(shared_display=True))
    with session.lock("box") as fd:
        session.save_mount_state("box", fd, state)
        assert session.load_mount_state("box", fd) == state
        session.reset("box", state_fd=fd)
        assert session.load_mount_state("box", fd) is None
    assert victim.read_text() == "KEEP"
    assert planted.exists()


def test_replacing_runtime_leaf_cannot_create_a_competing_lock(store, protected_runtime):
    attempted = Event()
    entered = Event()

    def join():
        attempted.set()
        with session.lock("box"):
            entered.set()

    with ThreadPoolExecutor(max_workers=1) as pool:
        with session.lock("box") as fd:
            pinned = os.fstat(fd)
            store.rename(store.with_name("old-box"))
            store.mkdir()
            job = pool.submit(join)
            assert attempted.wait(2)
            assert not entered.wait(0.1)
            assert os.path.samestat(pinned, os.fstat(fd))
        job.result(timeout=2)
    assert entered.is_set()
    assert len(list(protected_runtime.glob("lifecycle-*.lock"))) == 1


@pytest.mark.parametrize("platform,part", [
    ("linux", "runtime"), ("linux", "data"), ("linux", "container"),
    ("termux", "var"), ("termux", "lib"), ("termux", "runtime"),
    ("termux", "data"), ("termux", "container"),
])
def test_data_pin_refuses_links_below_platform_anchor(tmp_path, monkeypatch, platform, part):
    anchor = tmp_path / "anchor"
    anchor.mkdir()
    runtime = anchor / ("var/lib/chroot-distro" if platform == "termux" else "chroot-distro")
    monkeypatch.setattr(paths, "IS_TERMUX", platform == "termux")
    monkeypatch.setattr(paths, "TERMUX_PREFIX", str(anchor))
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(runtime))
    parts = {
        "var": anchor / "var", "lib": anchor / "var/lib", "runtime": runtime,
        "data": runtime / "data", "container": runtime / "data/box",
    }
    target = parts[part]
    target.parent.mkdir(parents=True, exist_ok=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    target.symlink_to(outside, target_is_directory=True)
    with pytest.raises(ChrootDistroError, match="session state"):
        with session.lock("box"):
            pytest.fail("planted data directory acquired")
    assert not list(outside.iterdir())


@pytest.mark.parametrize("termux", [False, True])
def test_data_pin_allows_alias_at_platform_anchor(tmp_path, monkeypatch, termux):
    actual = tmp_path / "actual"
    actual.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(actual, target_is_directory=True)
    suffix = "var/lib/chroot-distro" if termux else "chroot-distro"
    monkeypatch.setattr(paths, "IS_TERMUX", termux)
    monkeypatch.setattr(paths, "TERMUX_PREFIX", str(alias))
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(alias / suffix))
    with session.lock("box") as fd:
        assert os.path.samestat(os.fstat(fd), (actual / suffix / "data/box").stat())


@pytest.mark.parametrize("name", ["../outside", "", "a/b", "²"])
def test_state_directory_validates_names(name):
    with pytest.raises(InvalidNameError), session.lock(name):
        pytest.fail("invalid name acquired")


@pytest.mark.parametrize("payload", [b"[]", b"{", b"\xff", b"[" * 2000 + b"]" * 2000, b" " * (1024 * 1024 + 1)])
def test_invalid_protected_options_abort_startup(store, protected_runtime, payload):
    with session.lock("box") as fd:
        target = protected_runtime / session_registry.mount_state_name("box")
        target.write_bytes(payload)
        target.chmod(0o600)
        with pytest.raises(ChrootDistroError, match="saved mount options"):
            session.load_mount_state("box", fd)


@pytest.mark.parametrize("changed", ["boot", "runtime", "rootfs", "shape"])
def test_options_are_bound_to_boot_and_storage(store, monkeypatch, changed):
    state = session.MountState("c" * 32, None, options())
    with session.lock("box") as fd:
        session.save_mount_state("box", fd, state)
        assert session.load_mount_state("box", fd) == state
        if changed == "shape":
            malformed = session.MountState(state.generation, None, options(shared_home="yes"))
            session.save_mount_state("box", fd, malformed)
            with pytest.raises(ChrootDistroError, match="invalid saved mount options"):
                session.load_mount_state("box", fd)
        elif changed == "boot":
            monkeypatch.setattr(holder_state, "boot_id", lambda: "other-boot")
            assert session.load_mount_state("box", fd) is None
    if changed in ("runtime", "rootfs"):
        target = store if changed == "runtime" else store.parent.parent / "containers/box/rootfs"
        target.rename(target.with_name("old-" + target.name))
        target.mkdir()
        with session.lock("box") as fd, pytest.raises(ChrootDistroError, match="storage changed"):
            session.load_mount_state("box", fd)


def test_interrupted_publication_keeps_previous_options(store, monkeypatch):
    state = session.MountState("a" * 32, None, options())
    with session.lock("box") as fd:
        session.save_mount_state("box", fd, state)

        def interrupted(*args, **kwargs):
            raise KeyboardInterrupt

        with monkeypatch.context() as patch:
            patch.setattr(os, "replace", interrupted)
            with pytest.raises(KeyboardInterrupt):
                session.save_mount_state("box", fd, session.MountState(state.generation, None, options(shared_home=True)))
        assert session.load_mount_state("box", fd) == state


def test_lock_error_does_not_enter_transaction(store, monkeypatch):
    def fail(*args):
        raise OSError(errno.ENOLCK, "no locks")

    monkeypatch.setattr(fcntl, "flock", fail)
    with pytest.raises(ChrootDistroError, match="no locks"), session.lock("box"):
        pytest.fail("lock failure was ignored")


def test_lock_does_not_relabel_caller_error(store):
    failure = OSError(errno.EIO, "mount failed")
    with pytest.raises(OSError) as caught, session.lock("box"):
        raise failure
    assert caught.value is failure


@pytest.mark.parametrize("command", ["rename", "reset"])
def test_idle_detached_state_does_not_outlive_a_replaced_rootfs(store, monkeypatch, command):
    from chroot_distro.commands import rename, reset
    from chroot_distro.helpers import session_stop

    with session.lock("box") as fd:
        state = session.MountState("a" * 32, None, options(), retain_detached=True)
        session.save_mount_state("box", fd, state)

    monkeypatch.setattr(session, "get_active_chroot_pids", lambda name: [])
    monkeypatch.setattr(session_stop.mount_manager, "unmount_all", lambda *args, **kwargs: None)
    monkeypatch.setattr(session_stop.mount_manager, "get_active_mounts", lambda *args, **kwargs: [])
    if command == "rename":
        rename.command_rename(SimpleNamespace(orig_name="box", new_name="other"))
        assert paths.container_is_installed("other")
    else:
        rootfs = store.parent.parent / "containers/box/rootfs"
        (rootfs.parent / "manifest.json").write_text(json.dumps({"image_ref": "alpine:latest"}))
        monkeypatch.setattr(reset, "_run_install", lambda *args, **kwargs: rootfs.mkdir())
        reset.command_reset(SimpleNamespace(container_name="box"))
        assert paths.container_is_installed("box")
    with session.lock("box") as fd:
        assert session.load_mount_state("box", fd) is None
