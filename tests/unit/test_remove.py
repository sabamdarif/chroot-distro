import fcntl
import os
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call, patch

import pytest

from chroot_distro import locking, paths
from chroot_distro.commands import remove
from chroot_distro.commands.remove import command_remove
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.parser import build_parser


@pytest.fixture
def removal_storage(tmp_path, monkeypatch):
    runtime = tmp_path / "runtime"
    containers = runtime / "containers"
    (containers / "alpine" / "rootfs").mkdir(parents=True)
    (runtime / "data" / "alpine").mkdir(parents=True)
    monkeypatch.setattr(paths, "IS_TERMUX", False)
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(containers))
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(runtime))
    return runtime


def test_parser_remove():
    parser = build_parser()

    # Test basic parsing of 'remove'
    args = parser.parse_args(["remove", "alpine"])
    assert args.command == "remove"
    assert args.container_name == ["alpine"]

    # Test basic parsing of 'rm' alias
    args = parser.parse_args(["rm", "debian"])
    assert args.command == "rm"
    assert args.container_name == ["debian"]

    # Multiple containers at once
    args = parser.parse_args(["remove", "alpine", "debian", "ubuntu"])
    assert args.container_name == ["alpine", "debian", "ubuntu"]


def test_remove_container_not_installed(removal_storage, monkeypatch):
    mock_crit_error = Mock()
    monkeypatch.setattr(remove, "crit_error", mock_crit_error)
    args = SimpleNamespace(container_name="missing")

    with pytest.raises(SystemExit) as exc_info:
        command_remove(args)

    assert exc_info.value.code == 1
    mock_crit_error.assert_called_once_with("container 'missing' is not installed.")


def test_remove_preserves_lock_taken_by_another_opener(tmp_path, monkeypatch):
    container = tmp_path / "containers" / "alpine"
    rootfs = container / "rootfs"
    rootfs.mkdir(parents=True)
    locks = tmp_path / "locks"
    monkeypatch.setattr(locking, "RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(locking, "LOCKS_DIR", str(locks))
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(container.parent))
    monkeypatch.setattr(paths, "IS_TERMUX", False)
    monkeypatch.setattr(remove, "container_dir", lambda _: str(container))
    monkeypatch.setattr(remove, "container_rootfs", lambda _: str(rootfs))
    monkeypatch.setattr(remove.session_stop, "stop", Mock())

    with locking.ContainerLock("alpine", exclusive=True, command="install") as lock:
        lock_path = lock.lock_path

    with open(lock_path, "r+") as peer:

        class RemovalLock(locking.ContainerLock):
            def release(self):
                super().release()
                fcntl.flock(peer.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

        monkeypatch.setattr(remove, "ContainerLock", RemovalLock)
        command_remove(SimpleNamespace(container_name="alpine", verbose=False))

        assert not container.exists()
        assert os.path.samestat(os.stat(lock_path), os.fstat(peer.fileno()))
        contender = locking.ContainerLock("alpine", exclusive=True, command="install")
        assert not contender.acquire()


@pytest.mark.parametrize("failure", ["processes survived", "active mounts remain"])
def test_remove_keeps_both_trees_when_stop_is_incomplete(removal_storage, monkeypatch, failure):
    stop = Mock(side_effect=ChrootDistroError(failure))
    monkeypatch.setattr(remove.session_stop, "stop", stop)
    with pytest.raises(ChrootDistroError, match=failure):
        command_remove(SimpleNamespace(container_name="alpine", verbose=False))
    assert (removal_storage / "containers/alpine/rootfs").is_dir()
    assert (removal_storage / "data/alpine").is_dir()
    stop.assert_called_once()


def test_count_files(tmp_path):
    from chroot_distro.commands.remove import _count_files

    # Empty directory
    assert _count_files(str(tmp_path)) == 1

    # Directory with files
    (tmp_path / "file1.txt").write_text("hello")
    (tmp_path / "file2.txt").write_text("world")
    assert _count_files(str(tmp_path)) == 3

    # Nested directories
    subdir = tmp_path / "subdir"
    subdir.mkdir()
    (subdir / "nested.txt").write_text("nested")
    assert _count_files(str(tmp_path)) == 5  # tmp_path, file1, file2, subdir, nested.txt


def test_remove_progress_bar(removal_storage, monkeypatch):
    from chroot_distro import progress

    rootfs = removal_storage / "containers/alpine/rootfs"
    data = removal_storage / "data/alpine"
    (rootfs / "guest").write_text("guest")
    (data / "session").write_text("state")
    monkeypatch.setattr(remove.session_stop, "stop", Mock())
    monkeypatch.setattr(progress, "progress_active", lambda: True)
    draw, clear = Mock(), Mock()
    monkeypatch.setattr(progress, "draw_count_bar", draw)
    monkeypatch.setattr(progress, "clear_bar", clear)
    command_remove(SimpleNamespace(container_name="alpine", verbose=False))
    assert not rootfs.exists()
    assert not data.exists()
    assert draw.call_args == call(5, 5, label="Removing", unit="files")
    clear.assert_called_once()


def test_remove_accepts_marker_only_directory(removal_storage, monkeypatch):
    container = removal_storage / "containers/alpine"
    (container / "rootfs").rmdir()
    (container / ".install-incomplete").touch()
    stop = Mock()
    monkeypatch.setattr(remove.session_stop, "stop", stop)
    command_remove(SimpleNamespace(container_name="alpine"))
    stop.assert_not_called()
    assert not container.exists()
    assert not (removal_storage / "data/alpine").exists()


def test_partial_remove_stays_listed_after_rootfs_is_gone(removal_storage, monkeypatch):
    from chroot_distro import dirfd

    container = removal_storage / "containers/alpine"
    remnant = container / "stuck"
    remnant.touch()
    monkeypatch.setattr(remove.session_stop, "stop", Mock())
    unlink = dirfd._unlink_at

    def fail_one_leaf(fd, name, *args):
        if name == "stuck":
            raise PermissionError("injected removal failure")
        return unlink(fd, name, *args)

    args = SimpleNamespace(container_name="alpine")
    with monkeypatch.context() as fault:
        fault.setattr(dirfd, "_unlink_at", fail_one_leaf)
        with pytest.raises(SystemExit, match="1"):
            command_remove(args)

    assert not (container / "rootfs").exists()
    assert remnant.exists()
    assert paths.discover_containers() == ([], ["alpine"])
    command_remove(args)
    assert not container.exists()
