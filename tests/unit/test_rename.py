import errno
import os
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from chroot_distro import locking, paths
from chroot_distro.commands import rename
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.syscalls import _libc


@pytest.fixture
def store(tmp_path, monkeypatch):
    runtime = tmp_path / "runtime"
    containers = runtime / "containers"
    data = runtime / "data"
    (containers / "box/rootfs").mkdir(parents=True)
    (containers / "box/rootfs/guest").write_text("guest")
    (data / "box").mkdir(parents=True)
    (data / "box/run.log").write_text("log")
    monkeypatch.setattr(paths, "IS_TERMUX", False)
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(runtime))
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(containers))
    monkeypatch.setattr(locking, "RUNTIME_DIR", str(runtime))
    monkeypatch.setattr(locking, "LOCKS_DIR", str(runtime / "locks"))
    monkeypatch.setattr(rename.session, "get_active_chroot_pids", lambda _: [])
    monkeypatch.setattr(rename.session, "has_active_session", lambda _: False)
    return containers, data


def run_rename():
    rename.command_rename(SimpleNamespace(orig_name="box", new_name="next"))


def test_rename_moves_rootfs_and_run_log(store):
    containers, data = store
    rootfs_stat = (containers / "box/rootfs").stat()
    run_rename()
    assert not (containers / "box").exists()
    assert not (data / "box").exists()
    assert os.path.samestat(rootfs_stat, (containers / "next/rootfs").stat())
    assert (data / "next/run.log").read_text() == "log"


@pytest.mark.parametrize("tree", [0, 1])
@pytest.mark.parametrize("kind", ["directory", "dangling link"])
def test_rename_refuses_occupied_names_before_cleanup(store, monkeypatch, tree, kind):
    containers, data = store
    target = store[tree] / "next"
    if kind == "directory":
        target.mkdir()
    else:
        target.symlink_to(store[tree] / "missing")
    cleanup = Mock()
    monkeypatch.setattr(rename.session_stop, "cleanup_idle", cleanup)

    with pytest.raises(ChrootDistroError, match="already exists"):
        run_rename()

    cleanup.assert_not_called()
    assert target.is_symlink() if kind == "dangling link" else target.is_dir()
    assert (containers / "box/rootfs/guest").read_text() == "guest"
    assert (data / "box/run.log").read_text() == "log"


@pytest.mark.parametrize("reason", ["active", "mount"])
def test_rename_refusal_preserves_the_source_trees(store, monkeypatch, reason):
    containers, data = store
    if reason == "active":
        monkeypatch.setattr(rename.session, "has_active_session", lambda _: True)
    else:
        monkeypatch.setattr(rename.mount_manager, "refuse_rootfs_mounts", Mock(side_effect=ChrootDistroError("mount busy")))

    with pytest.raises(ChrootDistroError, match="active sessions|mount busy"):
        run_rename()

    assert (containers / "box/rootfs/guest").read_text() == "guest"
    assert (data / "box/run.log").read_text() == "log"
    assert not (data / "next").exists()


@pytest.mark.parametrize("error", [errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP])
def test_rename_reports_unsupported_no_replace_before_move(store, monkeypatch, error):
    containers, data = store
    monkeypatch.setattr(rename, "rename_noreplace_at", Mock(side_effect=OSError(error, "injected")))
    with pytest.raises(ChrootDistroError, match="support for rename without replacement"):
        run_rename()
    assert (containers / "box/rootfs/guest").is_file()
    assert (data / "box/run.log").is_file()
    assert not (data / "next").exists()


@pytest.mark.parametrize("block_rollback", [False, True])
def test_rename_recovers_runtime_data_after_container_move_fails(store, monkeypatch, block_rollback):
    containers, data = store
    orig_move = rename.rename_noreplace_at

    def occupy_after_first_move(src_fd, src, dst_fd, dst):
        if src != dst and os.path.samestat(os.fstat(src_fd), containers.stat()):
            assert (data / "next/run.log").is_file()
            (containers / "next").mkdir()
            if block_rollback:
                (data / "box").mkdir()
                (data / "box/keep").write_text("new owner")
        return orig_move(src_fd, src, dst_fd, dst)

    monkeypatch.setattr(rename, "rename_noreplace_at", occupy_after_first_move)
    with pytest.raises(ChrootDistroError, match="Rollback failed" if block_rollback else "Failed to rename"):
        run_rename()

    assert (containers / "box/rootfs/guest").read_text() == "guest"
    assert (containers / "next").is_dir()
    if block_rollback:
        assert (data / "next/run.log").read_text() == "log"
        assert (data / "box/keep").read_text() == "new owner"
    else:
        assert (data / "box/run.log").read_text() == "log"
        assert not (data / "next").exists()


def test_renameat2_uses_arm_process_abi_when_bionic_symbol_is_missing(monkeypatch):
    libc = SimpleNamespace(syscall=Mock(return_value=0))
    monkeypatch.setattr(_libc, "get_libc", lambda: libc)
    monkeypatch.setattr(_libc, "syscall_libc", lambda: libc)
    monkeypatch.setattr(_libc.sys, "platform", "android")
    monkeypatch.setattr(_libc.sys, "implementation", SimpleNamespace(_multiarch="arm-linux-androideabi"))
    monkeypatch.setattr(_libc.ctypes, "sizeof", lambda _: 4)
    monkeypatch.setattr(_libc.os, "uname", lambda: SimpleNamespace(machine="aarch64"))

    _libc.rename_noreplace_at(10, "box", 20, "next")
    number, *args = libc.syscall.call_args.args
    assert number.value == 382
    assert args == [10, b"box", 20, b"next", 1]
