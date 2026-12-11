import errno
import io
import os
import stat
import sys
import tarfile
from pathlib import Path
from unittest.mock import Mock

import pytest

from chroot_distro import dirfd, ownership
from chroot_distro.helpers import isolation, namespace, shifted_rootfs, tar_write

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "android"), reason="requires Linux filesystem attributes")


@pytest.fixture
def rootfs(tmp_path, monkeypatch):
    monkeypatch.setattr(ownership, "_ROOT_ATTR", "user.chroot_distro.rootfs")
    monkeypatch.setattr(shifted_rootfs, "_PENDING", "user.chroot_distro.rootfs_pending")
    root = tmp_path / "rootfs"
    root.mkdir()
    (root / "payload").write_text("before")
    return tmp_path, root


def test_rootfs_copy_preserves_data_modes_and_hardlinks(rootfs):
    parent, source = rootfs
    target = parent / "copy"
    target.mkdir()
    os.link(source / "payload", source / "alias")
    (source / "relative").symlink_to("payload")
    (source / "payload").chmod(0o640)
    os.mkfifo(source / "pipe", 0o600)
    source_fd = dirfd.opendir(str(source))
    target_fd = dirfd.opendir(str(target))
    try:
        shifted_rootfs.copy_rootfs(source_fd, target_fd, None, None)
    finally:
        os.close(target_fd)
        os.close(source_fd)
    assert (target / "payload").read_text() == "before"
    assert (target / "payload").stat().st_ino == (target / "alias").stat().st_ino
    assert stat.S_IMODE((target / "payload").stat().st_mode) == 0o640
    assert os.readlink(target / "relative") == "payload"
    assert stat.S_ISFIFO((target / "pipe").stat().st_mode)


def test_failed_staging_keeps_original_selected(rootfs, monkeypatch):
    parent, source = rootfs
    monkeypatch.setattr(shifted_rootfs, "copy_rootfs", Mock(side_effect=OSError(errno.ENOSPC, "disk full")))
    fd = dirfd.opendir(str(parent))
    try:
        with pytest.raises(OSError, match="disk full"):
            shifted_rootfs.switch_rootfs(fd, ownership.OwnerMap(100000, 200000))
        assert ownership.rootfs_leaf(fd) == "rootfs"
        assert [entry.name for entry in parent.iterdir()] == ["rootfs"]
        assert (source / "payload").read_text() == "before"
    finally:
        os.close(fd)


def test_normalization_uses_the_latest_selected_tree(rootfs, monkeypatch):
    parent, _ = rootfs
    mapping = ownership.OwnerMap(100000, 200000)

    def copy_data(source, target, old, new):
        with open("payload", "r", opener=lambda path, flags: os.open(path, flags, dir_fd=source)) as content:
            data = content.read()
        Path(os.readlink(f"/proc/self/fd/{target}")).joinpath("payload").write_text(data)

    monkeypatch.setattr(shifted_rootfs, "copy_rootfs", copy_data)
    fd = dirfd.opendir(str(parent))
    try:
        shifted = shifted_rootfs.switch_rootfs(fd, mapping)
        assert shifted_rootfs.switch_rootfs(fd, mapping) == shifted
        (parent / shifted / "payload").write_text("latest")
        normal = shifted_rootfs.switch_rootfs(fd, None)
        assert normal == ownership.rootfs_leaf(fd)
        assert (parent / normal / "payload").read_text() == "latest"
        assert not (parent / shifted).exists()
    finally:
        os.close(fd)


def test_recovery_after_interrupted_copy(rootfs, monkeypatch):
    parent, source = rootfs
    monkeypatch.setattr(shifted_rootfs, "copy_rootfs", lambda *_: os._exit(19))
    fd = dirfd.opendir(str(parent))
    try:
        child = os.fork()
        if child == 0:
            shifted_rootfs.switch_rootfs(fd, ownership.OwnerMap(100000, 200000))
            os._exit(1)
        assert os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 19
        assert len(list(parent.iterdir())) == 2
        shifted_rootfs.recover_rootfs(fd)
        assert ownership.rootfs_leaf(fd) == "rootfs"
        assert list(parent.iterdir()) == [source]
        assert (source / "payload").read_text() == "before"
    finally:
        os.close(fd)


def test_recovery_after_selector_was_written(rootfs, monkeypatch):
    parent, source = rootfs
    mapping = ownership.OwnerMap(100000, 200000)
    publish = shifted_rootfs.publish_rootfs

    def complete_copy(_source, target, _old, _new):
        Path(os.readlink(f"/proc/self/fd/{target}")).joinpath("payload").write_text("complete copy")

    def interrupt(directory, leaf, current, owner):
        publish(directory, leaf, current, owner)
        os._exit(23)

    monkeypatch.setattr(shifted_rootfs, "copy_rootfs", complete_copy)
    monkeypatch.setattr(shifted_rootfs, "publish_rootfs", interrupt)
    fd = dirfd.opendir(str(parent))
    try:
        child = os.fork()
        if child == 0:
            shifted_rootfs.switch_rootfs(fd, mapping)
            os._exit(1)
        assert os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 23
        assert source.exists()
        shifted_rootfs.recover_rootfs(fd)
        selected = parent / ownership.rootfs_leaf(fd)
        assert (selected / "payload").read_text() == "complete copy"
        assert list(parent.iterdir()) == [selected]
    finally:
        os.close(fd)


def test_backup_writes_guest_ids(rootfs):
    if os.getuid() == 0 or os.getgid() == 0:
        pytest.skip("requires a file owned by a non-root test account")
    _, source = rootfs
    fd = dirfd.opendir(str(source))
    archive = io.BytesIO()
    try:
        with tarfile.open(fileobj=archive, mode="w") as tf:
            tar_write.write_tree(
                tf, fd, "sample/rootfs", on_read=lambda _: None, output=None,
                owner_map=ownership.OwnerMap(os.getuid(), os.getgid()),
            )
    finally:
        os.close(fd)
    archive.seek(0)
    with tarfile.open(fileobj=archive) as tf:
        member = tf.getmember("sample/rootfs/payload")
        assert (member.uid, member.gid) == (0, 0)


def test_selection_prefers_native_and_uses_shift_when_needed(monkeypatch):
    mapping = ownership.OwnerMap(100000, 200000)
    monkeypatch.setattr(namespace, "_allocated_owners", lambda: mapping)
    probe = Mock(side_effect=(True, False))
    monkeypatch.setattr(namespace, "probe_rootfs_remap", probe)
    monkeypatch.setattr(namespace, "probe_unshare_flags", lambda **kwargs: namespace.CLONE_NEWUSER | namespace.CLONE_NEWNS)
    assert isolation.choose_ownership("/rootfs", None) is None
    assert isolation.choose_ownership("/rootfs", None) == mapping


def test_selection_without_user_namespaces_explains_the_fallback(monkeypatch):
    monkeypatch.setattr(namespace, "_allocated_owners", lambda: ownership.OwnerMap(100000, 200000))
    monkeypatch.setattr(namespace, "probe_rootfs_remap", lambda *a, **kw: False)
    monkeypatch.setattr(namespace, "probe_unshare_flags", lambda **kw: namespace.CLONE_NEWNS)
    warning = Mock()
    monkeypatch.setattr(isolation, "warn", warning)
    assert isolation.choose_ownership("/rootfs", None) is None
    warning.assert_called_once_with("A user namespace is unavailable. Continuing without ID remapping.")


def test_independent_maps_translate_both_directions():
    mapping = ownership.OwnerMap(100000, 200000)
    assert mapping.proc_maps() == ("0 100000 65536\n", "0 200000 65536\n")
    assert mapping.to_guest(*mapping.to_host(65534, 33)) == (65534, 33)
    with pytest.raises(OSError, match="outside"):
        mapping.to_guest(0, 0)
