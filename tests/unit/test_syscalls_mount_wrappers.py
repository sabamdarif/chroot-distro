import errno
import os
from unittest.mock import patch

import pytest

from chroot_distro.syscalls import mount
from chroot_distro.syscalls._constants import (
    MS_BIND,
    MS_NODEV,
    MS_NOSUID,
    MS_PRIVATE,
    MS_RDONLY,
    MS_REC,
    MS_REMOUNT,
)


# ── _encode ─────────────────────────────────────────────────────────────────
def test_encode_none_passthrough():
    assert mount._encode(None) is None
    assert mount._encode("abc") == b"abc"


# ── _parse_mount_options ──────────────────────────────────────────────────────
def test_parse_mount_options_empty():
    assert mount._parse_mount_options("") == 0


def test_parse_mount_options_recognised():
    flags = mount._parse_mount_options("ro,nosuid,nodev")
    assert flags == (MS_RDONLY | MS_NOSUID | MS_NODEV)


def test_parse_mount_options_ignores_unknown():
    # size=64m belongs in data, not flags -> ignored here.
    assert mount._parse_mount_options("ro,size=64m") == MS_RDONLY


# ── _parse_and_split_mount_options ────────────────────────────────────────────
def test_parse_and_split_separates_data():
    flags, data = mount._parse_and_split_mount_options("ro,mode=0755,nosuid")
    assert flags == (MS_RDONLY | MS_NOSUID)
    assert data == "mode=0755"


def test_parse_and_split_empty():
    assert mount._parse_and_split_mount_options("", initial_flags=MS_REC) == (MS_REC, "")


# ── native_mount ──────────────────────────────────────────────────────────────
def test_native_mount_encodes_and_forwards():
    with patch.object(mount, "libc_mount") as m:
        mount.native_mount("src", "/tgt", "tmpfs", 5, "mode=0755")
    m.assert_called_once_with(b"src", b"/tgt", b"tmpfs", 5, b"mode=0755")


def test_native_mount_none_args():
    with patch.object(mount, "libc_mount") as m:
        mount.native_mount(None, "/tgt", None, 0, None)
    m.assert_called_once_with(None, b"/tgt", None, 0, None)


# ── bind_mount ────────────────────────────────────────────────────────────────
def test_bind_mount_plain():
    with patch.object(mount, "libc_mount") as m:
        mount.bind_mount("/src", "/tgt")
    # Only the initial bind, no remount (no extra flags).
    m.assert_called_once()
    assert m.call_args.args[3] == MS_BIND


def test_bind_mount_recursive_readonly_remounts(tmp_path):
    with patch.object(mount, "libc_mount") as m, patch.object(mount, "mount_setattr") as setattr:
        mount.bind_mount("/src", str(tmp_path), recursive=True, readonly=True)
    assert m.call_args.args[3] == (MS_BIND | MS_REC)
    setattr.assert_called_once()
    assert setattr.call_args.args[2] == mount.AT_EMPTY_PATH | mount.AT_RECURSIVE
    assert setattr.call_args.args[3].attr_set == 1


def test_bind_mount_options_trigger_remount():
    with patch.object(mount, "libc_mount") as m, patch.object(mount, "remount_bind") as remount:
        mount.bind_mount("/src", "/tgt", options="nosuid")
    m.assert_called_once()
    remount.assert_called_once_with("/tgt", flags=MS_NOSUID, recursive=False)


def test_legacy_recursive_remount_preserves_each_mounts_flags(tmp_path, monkeypatch):
    child = tmp_path / "child"
    child.mkdir()
    mounts = {
        11: mount.MountInfo(11, 1, "0:22", "/", str(tmp_path), "rw,nosuid"),
        12: mount.MountInfo(12, 11, "0:23", "/", str(child), "rw,nodev"),
    }
    calls = []

    def unavailable(*args):
        raise OSError(errno.ENOSYS, "no mount_setattr")

    def no_fdinfo_id(*args):
        raise OSError(errno.ENOTSUP, "no mount id")

    def native_mount(source, target, fs, flags, data):
        calls.append((os.readlink(target), flags))
        for mount_id, entry in mounts.items():
            if entry.target == os.readlink(target):
                mounts[mount_id] = entry._replace(options=entry.options + ",ro")
                break

    monkeypatch.setattr(mount, "mount_setattr", unavailable)
    monkeypatch.setattr(mount.dirfd, "_mount_id", no_fdinfo_id)
    monkeypatch.setattr(mount, "read_mountinfo", lambda: mounts.copy())
    monkeypatch.setattr(mount, "native_mount", native_mount)

    mount.remount_bind(str(tmp_path), recursive=True)
    assert calls == [
        (str(tmp_path), MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID),
        (str(child), MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV),
    ]


def test_legacy_remount_reports_failure_with_no_existing_restrictions(tmp_path, monkeypatch):
    entry = mount.MountInfo(11, 1, "0:22", "/", str(tmp_path), "rw")
    monkeypatch.setattr(mount, "read_mountinfo", lambda: {11: entry})
    monkeypatch.setattr(mount.dirfd, "_mount_id", lambda fd: 11)
    with patch.object(mount, "mount_setattr", side_effect=OSError(errno.ENOSYS, "unsupported")), patch.object(
        mount, "native_mount", side_effect=OSError(errno.EPERM, "remount refused")
    ):
        with pytest.raises(OSError, match="remount refused"):
            mount.remount_bind(str(tmp_path))


# ── mount_filesystem ──────────────────────────────────────────────────────────
def test_mount_filesystem_splits_options():
    with patch.object(mount, "libc_mount") as m:
        mount.mount_filesystem("tmpfs", "/tgt", "tmpfs", options="nosuid,size=64m")
    args = m.call_args.args
    assert args[2] == b"tmpfs"
    assert args[3] == MS_NOSUID
    assert args[4] == b"size=64m"


# ── set_propagation ───────────────────────────────────────────────────────────
def test_set_propagation():
    with patch.object(mount, "libc_mount") as m:
        mount.set_propagation("/", MS_PRIVATE | MS_REC)
    args = m.call_args.args
    assert args[0] == b"none"
    assert args[1] == b"/"
    assert args[3] == (MS_PRIVATE | MS_REC)
