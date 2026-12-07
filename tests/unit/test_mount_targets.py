"""The descriptor walk that every mount target goes through.

The rootfs is untrusted input (a pulled layer, a local archive, a backup), so
a mount target must never be a joined name: a symlink on the path is the
host-write hole the walk refuses. These tests build real trees on disk and
exercise the walk and the verify helpers directly, without any mount(2).
"""

import errno
import os
import stat

import pytest

from chroot_distro.exceptions import MountError, MountRefusedError, MountRollbackError
from chroot_distro.helpers import mount_targets as mt


def test_guest_parts_refuses_outside_rootfs(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    with pytest.raises(MountRefusedError):
        mt.guest_parts(str(outside), str(tmp_path / "root" / "escape"))


def test_guest_parts_splits_components(tmp_path):
    root = tmp_path / "root"
    parts = mt.guest_parts(str(root), str(root / "dev" / "pts"))
    assert parts == ["dev", "pts"]


def test_resolve_refuses_symlink_component(tmp_path):
    root = tmp_path / "root"
    (root / "real").mkdir(parents=True)
    (root / "link").symlink_to("real")
    with pytest.raises(MountRefusedError):
        mt.resolve_mount_target(str(root), ["link", "x"], want="dir", create=True)


def test_resolve_refuses_symlink_leaf(tmp_path):
    root = tmp_path / "root"
    host_dir = tmp_path / "host"
    host_dir.mkdir()
    root.mkdir()
    (root / "proc").symlink_to(str(host_dir))
    with pytest.raises(MountRefusedError):
        mt.resolve_mount_target(str(root), ["proc"], want="any", create=True)
    with pytest.raises(MountRefusedError):
        mt.resolve_mount_target(str(root), ["proc"], want="dir", create=False)


def test_resolve_refuses_file_where_dir_wanted(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "plain").write_text("x")
    with pytest.raises(MountRefusedError):
        mt.resolve_mount_target(str(root), ["plain", "child"], want="dir", create=False)


def test_resolve_missing_returns_none_when_not_creating(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    assert mt.resolve_mount_target(str(root), ["dev", "pts"], want="dir", create=False) is None


def test_resolve_creates_directories(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    fd = mt.resolve_mount_target(str(root), ["dev", "pts"], want="dir", create=True)
    try:
        assert (root / "dev" / "pts").is_dir()
    finally:
        os.close(fd)


def test_resolve_creates_file_stub_for_any(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    created: list[list[str]] = []
    fd = mt.resolve_mount_target(str(root), ["etc", "resolv.conf"], want="any", create=True, created=created)
    try:
        assert (root / "etc" / "resolv.conf").is_file()
        assert created == [["etc", "resolv.conf"]]
    finally:
        os.close(fd)


def test_resolve_file_refuses_symlink_and_nonregular(tmp_path):
    root = tmp_path / "root"
    (root / "dev").mkdir(parents=True)
    (root / "dev" / "null").symlink_to("/dev/null")
    with pytest.raises(MountRefusedError):
        mt.resolve_mount_target(str(root), ["dev", "null"], want="file", create=False)


def test_verify_dev_null_rejects_planted_file(tmp_path):
    planted = tmp_path / "null"
    planted.write_text("not a device")
    fd = os.open(planted, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        assert mt.verify_dev_null(fd) is False
    finally:
        os.close(fd)


def test_verify_dev_node_rejects_wrong_type_and_numbers(tmp_path):
    wrong = tmp_path / "wrong"
    wrong.write_text("x")
    fd = os.open(wrong, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        assert mt.verify_dev_node(fd, 1, 3) is False
    finally:
        os.close(fd)
    # mknod needs privileges, so the real char 1:3 device is the positive case
    fd = os.open("/dev/null", os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        assert mt.verify_dev_node(fd, 1, 3) is True
        assert mt.verify_dev_node(fd, 1, 5) is False
    finally:
        os.close(fd)


def test_unlink_mount_target_removes_stub(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    created: list[list[str]] = []
    fd = mt.resolve_mount_target(str(root), ["a", "b", "stub"], want="any", create=True, created=created)
    os.close(fd)
    mt.unlink_mount_target(str(root), created[0])
    assert not (root / "a" / "b" / "stub").exists()
    # the made parents stay; only the leaf is rolled back
    assert (root / "a" / "b").is_dir()


def test_failed_bind_options_detach_new_mount_and_remove_its_stub(tmp_path, monkeypatch):
    root = tmp_path / "rootfs"
    root.mkdir()
    calls = []
    monkeypatch.setattr(mt, "native_mount", lambda *args: calls.append("bind"))
    monkeypatch.setattr(mt, "set_propagation", lambda target, flags: calls.append(("private", flags)))

    def remount(*args, **kwargs):
        raise OSError(errno.EPERM, "remount refused")

    def detach(target, *, lazy):
        assert lazy and os.readlink(target) == str(root / "stub")
        calls.append("detach")

    monkeypatch.setattr(mt, "remount_bind", remount)
    monkeypatch.setattr(mt, "native_umount", detach)
    with pytest.raises(OSError, match="remount refused"):
        mt.bind_mount_fd("/source", str(root), ["stub"], want="any", options="ro")
    assert calls == ["bind", ("private", mt.MS_REC | mt.MS_PRIVATE), "detach"]
    assert not (root / "stub").exists()


@pytest.mark.parametrize("refuse_private", [False, True])
def test_failed_bind_propagation_requires_private_tree_before_rollback(tmp_path, monkeypatch, refuse_private):
    root = tmp_path / "rootfs"
    root.mkdir()
    calls = []
    monkeypatch.setattr(mt, "native_mount", lambda *args: calls.append("bind"))

    def propagation(target, flags):
        assert os.readlink(target) == str(root / "stub")
        calls.append(flags)
        if flags == mt.MS_REC | mt.MS_SLAVE or refuse_private:
            raise OSError(errno.EPERM, "propagation refused")

    monkeypatch.setattr(mt, "set_propagation", propagation)
    monkeypatch.setattr(mt, "native_umount", lambda target, **kw: calls.append(("detach", kw)))
    error = MountRollbackError if refuse_private else OSError
    with pytest.raises(error):
        mt.bind_mount_fd("/source", str(root), ["stub"], want="any", recursive=True, restrict_propagation=True)
    assert calls[:3] == ["bind", mt.MS_REC | mt.MS_SLAVE, mt.MS_REC | mt.MS_PRIVATE]
    if refuse_private:
        assert len(calls) == 3
        assert (root / "stub").exists()
    else:
        assert calls[3] == ("detach", {"lazy": True})
        assert not (root / "stub").exists()


def test_unlink_mount_target_will_not_follow_a_swapped_name(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    victim = root / "victim"
    victim.write_text("keep me")
    # someone swaps the stub name for a symlink to the victim; unlink removes
    # the link itself, and the victim stays untouched
    (root / "stub").symlink_to(str(victim))
    mt.unlink_mount_target(str(root), ["stub"])
    assert victim.exists()
    assert not (root / "stub").exists()


def test_open_ptmx_rejects_a_planted_node(tmp_path, monkeypatch):
    root = tmp_path / "root"
    (root / "dev" / "pts").mkdir(parents=True)
    # A planted stand-in: not a device at all, since mknod needs root.
    (root / "dev" / "pts" / "ptmx").write_text("fake")
    fd = os.open(root / "dev" / "pts" / "ptmx", os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        assert mt.verify_dev_node(fd, 5, 2) is False
    finally:
        os.close(fd)


def test_open_ptmx_rejects_a_symlinked_pts(tmp_path):
    root = tmp_path / "root"
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (root / "dev").mkdir(parents=True)
    (root / "dev" / "pts").symlink_to(str(elsewhere))
    assert mt.open_ptmx(str(root)) is None


# ── the mask and read-only helpers (item 4) ────────────────────────────────────

def _fake_fd(tmp_path, name="stub"):
    f = tmp_path / name
    f.write_text("x")
    return os.open(f, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)


def test_mask_path_binds_devnull_over_a_file(tmp_path, monkeypatch):
    root = tmp_path / "root"
    (root / "proc").mkdir(parents=True)
    (root / "proc" / "kcore").write_text("secret")
    target = _fake_fd(tmp_path, "kcore")
    mounts = []
    monkeypatch.setattr(mt, "verify_dev_null", lambda fd: True)
    monkeypatch.setattr(mt, "native_mount", lambda src, tgt, fs, flags, data: mounts.append((src, tgt, fs, flags)))
    monkeypatch.setattr(mt, "resolve_mount_target", lambda rootfs, parts, **kw: target)

    assert mt.mask_path(str(root), ["proc", "kcore"], is_dir=False) is True
    assert mounts and mounts[0][0] == "/dev/null"



def test_mask_path_mounts_ro_tmpfs_over_a_dir(tmp_path, monkeypatch):
    root = tmp_path / "root"
    (root / "proc" / "acpi").mkdir(parents=True)
    mounts = []
    monkeypatch.setattr(mt, "mount_filesystem_fd", lambda *a, **kw: mounts.append((a, kw)) or True)

    assert mt.mask_path(str(root), ["proc", "acpi"], is_dir=True) is True
    assert mounts and mounts[0][0][0] == "tmpfs"
    assert mounts[0][1]["options"] == "ro,nosuid,nodev,noexec"


def test_mask_path_missing_target_returns_false(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    assert mt.mask_path(str(root), ["proc", "kcore"], is_dir=False) is False


def test_readonly_path_self_binds_and_remounts_ro(tmp_path, monkeypatch):
    root = tmp_path / "root"
    (root / "proc").mkdir(parents=True)
    stub = tmp_path / "stub"
    stub.write_text("x")

    def fresh_fd(rootfs, parts, **kw):
        # each resolve opens its own descriptor; the helper closes each
        return os.open(stub, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)

    monkeypatch.setattr(mt, "resolve_mount_target", fresh_fd)
    mounts = []
    remounts = []
    monkeypatch.setattr(mt, "native_mount", lambda src, tgt, fs, flags, data: mounts.append((src, tgt, flags)))
    monkeypatch.setattr(mt, "remount_bind", lambda tgt, **kw: remounts.append(tgt))

    assert mt.readonly_path(str(root), ["proc", "sys"]) is True
    # one self-bind, then one read-only remount of the re-resolved leaf
    assert len(mounts) == 1
    assert mounts[0][0].startswith("/proc/self/fd/")
    assert remounts and remounts[0].startswith("/proc/self/fd/")


def test_readonly_path_missing_target_returns_false(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    assert mt.readonly_path(str(root), ["proc", "sys"]) is False
