import contextlib
import os
import sys
from unittest.mock import MagicMock

import pytest

# Stub Linux-only modules if not on Linux to allow tests to run on Windows/macOS
if sys.platform != "linux":
    # Mock fcntl
    if "fcntl" not in sys.modules:
        sys.modules["fcntl"] = MagicMock()

    # Mock pwd
    if "pwd" not in sys.modules:
        pwd_mock = MagicMock()
        pwd_mock.getpwuid.return_value = MagicMock(pw_name="root", pw_dir="/root")
        pwd_mock.getpwnam.return_value = MagicMock(pw_name="root", pw_dir="/root")
        sys.modules["pwd"] = pwd_mock

    # Mock grp
    if "grp" not in sys.modules:
        sys.modules["grp"] = MagicMock()

    # Mock termios
    if "termios" not in sys.modules:
        sys.modules["termios"] = MagicMock()

    # Mock os features missing on Windows
    import os

    if not hasattr(os, "getuid"):
        os.getuid = lambda: 1000
    if not hasattr(os, "geteuid"):
        os.geteuid = lambda: 1000
    if not hasattr(os, "getgid"):
        os.getgid = lambda: 1000
    if not hasattr(os, "getgroups"):
        os.getgroups = lambda: [1000]
    if not hasattr(os, "chown"):
        os.chown = lambda path, uid, gid: None

    # Mock signal features missing on Windows
    import signal

    for sig in ["SIGHUP", "SIGQUIT", "SIGKILL", "SIGUSR1", "SIGUSR2", "SIGALRM", "SIGCHLD"]:
        if not hasattr(signal, sig):
            setattr(signal, sig, 999)


@pytest.fixture(autouse=True)
def protected_runtime(tmp_path, monkeypatch):
    from chroot_distro import dirfd
    from chroot_distro.helpers import holder_state

    directory = tmp_path / "protected-runtime"

    @contextlib.contextmanager
    def authority(*, create=False):
        if create:
            directory.mkdir(mode=0o700, exist_ok=True)
        fd = dirfd.opendir(str(directory))
        try:
            yield fd
        finally:
            os.close(fd)

    monkeypatch.setattr(holder_state, "authority", authority)
    monkeypatch.setattr(holder_state, "authority_path", lambda: str(directory))
    return directory


@pytest.fixture
def make_hardlink():
    from chroot_distro.syscalls._libc import link_at

    def create(source, destination):
        link_at(None, os.fspath(source), None, os.fspath(destination))

    return create


@pytest.fixture
def mock_build_ownership(monkeypatch):
    from chroot_distro.helpers.build_engine import copy_step

    monkeypatch.setattr(os, "fchown", lambda *_args: None)
    monkeypatch.setattr(copy_step, "chown_fd", lambda *_args: None)
