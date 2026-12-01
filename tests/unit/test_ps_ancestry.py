"""Kernel process identity is read from the descriptor used to act."""

import errno
import os
import signal

import pytest

from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.helpers import session
from chroot_distro.syscalls import process


def test_stat_handles_parentheses_and_spaces_in_the_process_name(tmp_path):
    task = tmp_path / "task"
    task.mkdir()
    fields = ["S", "17", *("0" for _ in range(17)), "502"]
    (task / "stat").write_text("42 (the ) command) " + " ".join(fields))
    fd = os.open(task, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert process.start_ticks(fd) == 502
    finally:
        os.close(fd)


@pytest.mark.parametrize("reused, same_root", [(True, True), (False, False), (False, True)])
def test_verify_identity_and_root_on_the_same_signal_descriptor(tmp_path, monkeypatch, reused, same_root):
    task = tmp_path / "task"
    task.mkdir()
    root = tmp_path / "root"
    root.mkdir()
    (task / "root").symlink_to(root if same_root else tmp_path)
    signals = []
    monkeypatch.setattr(session, "open_process", lambda pid: os.open(task, os.O_RDONLY | os.O_DIRECTORY))
    monkeypatch.setattr(session, "start_ticks", lambda fd: 9 if reused else 7)
    monkeypatch.setattr(session, "send_signal", lambda fd, signum: signals.append((os.fstat(fd), signum)))
    session._signal_chroot_process(root.stat(), 123, 7, signal.SIGTERM, tracked=False)
    assert len(signals) == int(not reused and same_root)
    if signals:
        assert os.path.samestat(signals[0][0], task.stat())


def test_missing_proc_is_a_failure_when_container_exists(tmp_path, monkeypatch):
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    real_open = os.open

    def open_path(path, *args, **kwargs):
        if path == "/proc":
            raise FileNotFoundError(errno.ENOENT, "missing", path)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(session.paths, "open_container_rootfs", lambda name: os.dup(fd))
    monkeypatch.setattr(session.os, "open", open_path)
    try:
        with pytest.raises(ChrootDistroError, match="procfs"):
            session.get_active_chroot_pids("box")
    finally:
        os.close(fd)
