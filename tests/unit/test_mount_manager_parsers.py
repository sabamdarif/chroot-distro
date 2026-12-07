import errno
import io
import os
from unittest.mock import Mock

import pytest

from chroot_distro.exceptions import MountError
from chroot_distro.helpers import mount_manager as mm
from chroot_distro.syscalls import mount
from chroot_distro.syscalls.mount import MountInfo


# ── decode_mount_path ──────────────────────────────────────────────────────────
def test_decode_mount_path_space():
    assert mm.decode_mount_path("/mnt/with\\040space") == "/mnt/with space"


def test_decode_mount_path_tab_and_newline():
    # \011 tab, \012 newline
    assert mm.decode_mount_path("/a\\011b\\012c") == "/a\tb\nc"


def test_decode_mount_path_no_escapes():
    assert mm.decode_mount_path("/plain/path") == "/plain/path"


def test_mountinfo_preserves_non_separator_whitespace(monkeypatch):
    target = "/root/unicode\u2003space\rchild"
    data = f"1 2 0:1 / {target} rw - tmpfs tmpfs rw\n".encode()

    def open_mountinfo(path, **kwargs):
        assert path == "/proc/self/mountinfo"
        return io.TextIOWrapper(io.BytesIO(data), **kwargs)

    monkeypatch.setattr(mount, "open", open_mountinfo, raising=False)
    assert mount.read_mountinfo()[1].target == target


# ── _mounts_under_rootfs_from_lines ─────────────────────────────────────────────
def test_mounts_under_rootfs_filters_and_sorts(monkeypatch):
    monkeypatch.setattr("os.path.realpath", lambda p: p)
    lines = [
        "proc /proc proc rw 0 0",
        "tmpfs /root/rootfs/dev tmpfs rw 0 0",
        "tmpfs /root/rootfs/dev/shm tmpfs rw 0 0",
        "tmpfs /root/rootfs tmpfs rw 0 0",
        "tmpfs /other/place tmpfs rw 0 0",
        "malformed-line",
    ]
    result = mm._mounts_under_rootfs_from_lines(lines, "/root/rootfs")
    # Only mounts strictly under rootfs, deepest first; the mountpoint itself
    # is the Tier B idmapped rootfs stack and is never swept.
    assert result == [
        "/root/rootfs/dev/shm",
        "/root/rootfs/dev",
    ]


def test_mounts_under_rootfs_none_match(monkeypatch):
    monkeypatch.setattr("os.path.realpath", lambda p: p)
    assert mm._mounts_under_rootfs_from_lines(["proc /proc proc rw 0 0"], "/root/rootfs") == []


def test_mounts_under_rootfs_symlinked_rootfs_arg(monkeypatch):
    # rootfs given via a symlink alias still matches canonical mount entries.
    monkeypatch.setattr("os.path.realpath", lambda p: p.replace("/link", "/real"))
    lines = ["tmpfs /real/rootfs/dev tmpfs rw 0 0"]
    assert mm._mounts_under_rootfs_from_lines(lines, "/link/rootfs") == ["/real/rootfs/dev"]


# ── _filter_bind_options ────────────────────────────────────────────────────────
def test_filter_bind_options_drops_selinux():
    assert mm._filter_bind_options("ro,z,nosuid,Z") == "ro,nosuid"


def test_filter_bind_options_empty_tokens_skipped():
    assert mm._filter_bind_options("ro,,nosuid,") == "ro,nosuid"


def test_filter_bind_options_only_relabel_flags():
    assert mm._filter_bind_options("z,Z") == ""


def test_exec_marker_survives_locked_umount_and_allows_retry(tmp_path, monkeypatch):
    root = tmp_path / "rootfs"
    root.mkdir()
    marker = tmp_path / ".rootfs_exec_mount"
    marker.touch()
    mounts = {
        11: MountInfo(11, 1, "0:22", "/data", str(tmp_path), "rw,nosuid"),
        12: MountInfo(12, 11, "0:22", "/data/rootfs", str(root), "rw"),
    }
    monkeypatch.setattr(mm, "read_mountinfo", lambda: mounts.copy())
    monkeypatch.setattr(mm, "_mount_id", lambda fd: 12)
    monkeypatch.setattr(mm, "set_propagation", lambda *args: None)
    unmount = Mock(side_effect=OSError(errno.EINVAL, "locked mount"))
    monkeypatch.setattr(mm, "native_umount", unmount)
    with pytest.raises(MountError, match="remains mounted"):
        mm.release_rootfs_exec(str(root))
    assert marker.exists()

    def release(target, **kwargs):
        assert os.readlink(target) == str(root)
        del mounts[12]

    unmount.side_effect = release
    mm.release_rootfs_exec(str(root))
    assert not marker.exists()


def test_exec_marker_does_not_authorize_unrelated_root_mount(tmp_path, monkeypatch):
    root = tmp_path / "rootfs"
    root.mkdir()
    marker = tmp_path / ".rootfs_exec_mount"
    marker.touch()
    mounts = {12: MountInfo(12, 11, "0:22", "/", str(root), "rw")}
    monkeypatch.setattr(mm, "read_mountinfo", lambda: mounts)
    unmount = Mock()
    monkeypatch.setattr(mm, "native_umount", unmount)
    with pytest.raises(MountError, match="Cannot identify"):
        mm.release_rootfs_exec(str(root))
    assert marker.exists()
    unmount.assert_not_called()


def test_deletion_safety_check_refuses_mounted_rootfs(tmp_path, monkeypatch):
    root = str(tmp_path / "rootfs")
    monkeypatch.setattr(mm, "_read_proc_mounts_lines", lambda _: [f"tmpfs {root} tmpfs rw 0 0"])
    with pytest.raises(MountError, match="Refusing to delete"):
        mm.ensure_no_mounts(root)
