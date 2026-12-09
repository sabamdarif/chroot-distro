"""Cleanup isolates visible mount trees without touching their host sources."""

import errno
import io
import os
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from chroot_distro.exceptions import MountError, MountPropagationError, MountRollbackError
from chroot_distro.helpers import isolation, mount_manager as mm, mount_targets as mt
from chroot_distro.syscalls.mount import MountInfo


@pytest.fixture
def tree(tmp_path, monkeypatch):
    root = tmp_path / "rootfs"
    (root / "system/bin").mkdir(parents=True)
    mounts = {
        1: MountInfo(1, 0, "0:1", "/", "/", "rw"),
        2: MountInfo(2, 1, "0:2", "/", str(root / "system"), "rw"),
        3: MountInfo(3, 2, "0:3", "/", str(root / "system/bin"), "rw"),
    }
    calls = []

    def mount_id(fd):
        path = os.readlink(mt.fd_path(fd))
        matches = [entry for entry in mounts.values() if path == entry.target or path.startswith(entry.target.rstrip("/") + "/")]
        return max(matches, key=lambda entry: (len(entry.target), entry.mount_id)).mount_id

    def unmount(target, **kwargs):
        assert target.startswith("/proc/self/fd/")
        fd = int(target.rsplit("/", 1)[1])
        identity = mount_id(fd)
        calls.append(("unmount", identity, kwargs))
        del mounts[identity]

    monkeypatch.setattr(mm, "read_mountinfo", lambda: mounts.copy())
    monkeypatch.setattr(mm, "_mount_id", mount_id)
    monkeypatch.setattr(mm, "set_propagation", lambda target, flags: calls.append(("protect", mount_id(int(target.rsplit("/", 1)[1])), flags)))
    monkeypatch.setattr(mm, "native_umount", unmount)
    return SimpleNamespace(root=root, mounts=mounts, calls=calls, mount_id=mount_id)


@pytest.mark.parametrize("root_bound", [False, True])
def test_nested_unmount_protects_guest_ancestors_not_host_mount(tree, root_bound):
    if root_bound:
        tree.mounts[4] = MountInfo(4, 1, "0:1", str(tree.root), str(tree.root), "rw")
    mm.safe_unmount(str(tree.root / "system/bin"), rootfs=str(tree.root))
    expected = [("protect", 4, mm.MS_PRIVATE)] if root_bound else []
    assert tree.calls == expected + [
        ("protect", 2, mm.MS_PRIVATE),
        ("protect", 3, mm.MS_REC | mm.MS_PRIVATE),
        ("unmount", 3, {"lazy": True, "force": False}),
    ]
    assert 1 in tree.mounts and 2 in tree.mounts


def test_unmount_rechecks_each_revealed_stack(tree, monkeypatch):
    del tree.mounts[3]
    tree.mounts[4] = MountInfo(4, 1, "0:4", "/", str(tree.root / "system"), "rw")
    monkeypatch.setattr(mm, "get_active_mounts", lambda *args, **kw: [entry.target for key, entry in tree.mounts.items() if key != 1])
    mm.unmount_all(str(tree.root))
    assert tree.calls == [
        ("protect", 4, mm.MS_REC | mm.MS_PRIVATE), ("unmount", 4, {"lazy": True, "force": False}),
        ("protect", 2, mm.MS_REC | mm.MS_PRIVATE), ("unmount", 2, {"lazy": True, "force": False}),
    ]


def test_refused_protection_of_revealed_stack_leaves_it_mounted(tree, monkeypatch):
    del tree.mounts[3]
    tree.mounts[4] = MountInfo(4, 1, "0:4", "/", str(tree.root / "system"), "rw")
    monkeypatch.setattr(mm, "get_active_mounts", lambda *args, **kw: [entry.target for key, entry in tree.mounts.items() if key != 1])

    def protect(target, flags):
        identity = tree.mount_id(int(target.rsplit("/", 1)[1]))
        if identity == 2:
            raise OSError(errno.EPERM, "older shared mount refused")
        tree.calls.append(("protect", identity, flags))

    monkeypatch.setattr(mm, "set_propagation", protect)
    with pytest.raises(MountPropagationError, match="older shared mount"):
        mm.unmount_all(str(tree.root))
    assert tree.calls == [("protect", 4, mm.MS_REC | mm.MS_PRIVATE), ("unmount", 4, {"lazy": True, "force": False})]
    assert 2 in tree.mounts


@pytest.mark.parametrize("force", [False, True])
@pytest.mark.parametrize("failed_mount", [2, 3])
def test_propagation_failure_never_unmounts(tree, monkeypatch, force, failed_mount):
    def protect(target, flags):
        if tree.mount_id(int(target.rsplit("/", 1)[1])) == failed_mount:
            raise OSError(errno.EPERM, "propagation refused")

    monkeypatch.setattr(mm, "set_propagation", protect)
    with pytest.raises(MountPropagationError, match="propagation refused"):
        mm.safe_unmount(str(tree.root / "system/bin"), rootfs=str(tree.root), force=force)
    assert not tree.calls


def test_unmount_all_detaches_tree_without_accessing_its_children(tree, monkeypatch):
    sibling = tree.root / "system-other"
    sibling.mkdir()
    tree.mounts[4] = MountInfo(4, 1, "0:4", "/", str(sibling), "rw")
    open_target = mt.resolve_mount_target
    unmount = mm.native_umount

    def resolve(rootfs, parts, **kwargs):
        if parts == ["system", "bin"]:
            raise PermissionError(errno.EACCES, "mount root refused access")
        return open_target(rootfs, parts, **kwargs)

    def detach(target, **kwargs):
        identity = tree.mount_id(int(target.rsplit("/", 1)[1]))
        unmount(target, **kwargs)
        if identity == 2:
            del tree.mounts[3]

    monkeypatch.setattr(mt, "resolve_mount_target", resolve)
    monkeypatch.setattr(mm, "native_umount", detach)
    monkeypatch.setattr(
        mm, "get_active_mounts",
        lambda *args, **kw: [entry.target for key, entry in reversed(tree.mounts.items()) if key != 1],
    )
    mm.unmount_all(str(tree.root))
    assert set(tree.mounts) == {1}
    assert tree.calls == [
        ("protect", 4, mm.MS_REC | mm.MS_PRIVATE), ("unmount", 4, {"lazy": True, "force": False}),
        ("protect", 2, mm.MS_REC | mm.MS_PRIVATE), ("unmount", 2, {"lazy": True, "force": False}),
    ]


@pytest.mark.parametrize("leaf", [False, True])
def test_unmount_refuses_symlink_in_guest_target(tree, tmp_path, leaf):
    outside = tmp_path / "host"
    outside.mkdir()
    link = tree.root / ("system/link" if leaf else "link")
    link.symlink_to(outside)
    target = link if leaf else link / "child"
    with pytest.raises(MountPropagationError, match="symlink|refused"):
        mm.safe_unmount(str(target), rootfs=str(tree.root))
    assert not any(call[0] == "unmount" for call in tree.calls)


def test_unmount_without_target_does_not_change_host_mount(tree):
    mm.safe_unmount(str(tree.root / "missing"), rootfs=str(tree.root))
    mm.safe_unmount(str(tree.root), rootfs=str(tree.root))
    assert tree.calls == []


@pytest.mark.parametrize("failure", [OSError(errno.EACCES, "mountinfo refused"), ValueError("malformed mountinfo")])
def test_unreadable_mountinfo_refuses_cleanup(tree, monkeypatch, failure):
    monkeypatch.setattr(mm, "read_mountinfo", Mock(side_effect=failure))
    with pytest.raises(MountPropagationError):
        mm.safe_unmount(str(tree.root / "system"), rootfs=str(tree.root))
    assert tree.calls == []


def test_mount_identity_missing_from_table_refuses_cleanup(tree, monkeypatch):
    monkeypatch.setattr(mm, "_mount_id", lambda fd: 999)
    with pytest.raises(MountPropagationError, match="identity changed"):
        mm.safe_unmount(str(tree.root / "system"), rootfs=str(tree.root))
    assert tree.calls == []


@pytest.mark.parametrize("stacked", [False, True])
def test_legacy_kernel_requires_unambiguous_mount_target(tree, monkeypatch, stacked):
    monkeypatch.setattr(mm, "_mount_id", Mock(side_effect=OSError(errno.ENOTSUP, "no mount IDs")))
    if stacked:
        tree.mounts[4] = MountInfo(4, 1, "0:4", "/", str(tree.root / "system"), "rw")
        with pytest.raises(MountPropagationError, match="stacked mounts"):
            mm.safe_unmount(str(tree.root / "system"), rootfs=str(tree.root))
        assert tree.calls == []
    else:
        mm.safe_unmount(str(tree.root / "system"), rootfs=str(tree.root))
        assert tree.calls == [("protect", 2, mm.MS_REC | mm.MS_PRIVATE), ("unmount", 2, {"lazy": True, "force": False})]


@pytest.mark.parametrize("fail", [False, True])
def test_holder_protection_and_unmount_run_in_holder_view(tree, monkeypatch, fail):
    inside = False
    protect = mm.set_propagation
    unmount = mm.native_umount

    def call(fn, prepare):
        nonlocal inside
        inside = True
        fd = prepare()
        try:
            return fn(rootfs_fd=fd)
        finally:
            os.close(fd)
            inside = False

    def protected(target, flags):
        assert inside
        if fail:
            raise OSError(errno.EPERM, "holder propagation refused")
        protect(target, flags)

    def unmounted(target, **kw):
        assert inside
        unmount(target, **kw)

    monkeypatch.setattr(mm, "set_propagation", protected)
    monkeypatch.setattr(mm, "native_umount", unmounted)
    holder = SimpleNamespace(call=call)
    if fail:
        with pytest.raises(MountPropagationError, match="holder propagation refused"):
            mm.safe_unmount(str(tree.root / "system/bin"), holder=holder, rootfs=str(tree.root))
        assert tree.calls == []
    else:
        mm.safe_unmount(str(tree.root / "system/bin"), holder=holder, rootfs=str(tree.root))
        assert tree.calls[-1] == ("unmount", 3, {"lazy": True, "force": False})


def test_unavailable_holder_refuses_unmount(tree):
    holder = SimpleNamespace(call=lambda *a, **kw: None)
    with pytest.raises(MountPropagationError, match="holder's namespaces"):
        mm.safe_unmount(str(tree.root / "system"), holder=holder, rootfs=str(tree.root))
    assert tree.calls == []


def test_alias_cleanup_protects_each_mount_by_pinned_inode(tree, monkeypatch):
    monkeypatch.setattr(mm, "_mount_aliases", lambda *a: [(str(tree.root), str(tree.root / "system/bin"))])
    monkeypatch.setattr(mm, "open", lambda *a, **kw: io.StringIO(""), raising=False)
    mm._clean_mount_aliases("/marker", tree.root.stat(), verify=False)
    assert tree.calls == [
        ("protect", 2, mm.MS_PRIVATE), ("protect", 3, mm.MS_REC | mm.MS_PRIVATE),
        ("unmount", 3, {"lazy": True, "force": False}),
    ]


def test_alias_cleanup_detaches_inaccessible_children_and_rechecks_stack(tree, monkeypatch):
    root = str(tree.root)
    target = str(tree.root / "system")
    child = str(tree.root / "system/bin")
    tree.mounts[4] = MountInfo(4, 2, "0:4", "/", target, "rw")
    tree.mounts[3] = MountInfo(3, 4, "0:3", "/", child, "rw")
    resolve = mt.resolve_mount_target
    unmount = mm.native_umount

    def resolve_target(rootfs, parts, **kwargs):
        if parts == ["system", "bin"]:
            raise PermissionError(errno.EACCES, "mount root refused access")
        return resolve(rootfs, parts, **kwargs)

    def detach(target, **kwargs):
        fd = int(target.rsplit("/", 1)[1])
        if tree.mount_id(fd) == 4:
            del tree.mounts[3]
        unmount(target, **kwargs)

    monkeypatch.setattr(mt, "resolve_mount_target", resolve_target)
    monkeypatch.setattr(mm, "native_umount", detach)
    monkeypatch.setattr(mm, "open", lambda *a, **kw: io.StringIO("\n".join(
        f"none {entry.target} tmpfs rw 0 0" for entry in tree.mounts.values()
    )), raising=False)
    mm._clean_mount_aliases(root, tree.root.stat(), verify=True)
    assert set(tree.mounts) == {1}
    assert tree.calls == [
        ("protect", 4, mm.MS_REC | mm.MS_PRIVATE), ("unmount", 4, {"lazy": True, "force": False}),
        ("protect", 2, mm.MS_REC | mm.MS_PRIVATE), ("unmount", 2, {"lazy": True, "force": False}),
    ]


def test_alias_cleanup_checks_locked_mounts_on_verification(tree, monkeypatch):
    monkeypatch.setattr(mm, "native_umount", Mock(side_effect=OSError(errno.EINVAL, "mount locked")))
    monkeypatch.setattr(mm, "open", lambda *a, **kw: io.StringIO("\n".join(
        f"none {entry.target} tmpfs rw 0 0" for entry in tree.mounts.values()
    )), raising=False)
    marker = str(tree.root)
    root = tree.root.stat()
    mm._clean_mount_aliases(marker, root, verify=False)
    with pytest.raises(MountError, match="Active mounts remain"):
        mm._clean_mount_aliases(marker, root, verify=True)
    assert mm.native_umount.call_count == 2


def test_alias_cleanup_does_not_suppress_root_propagation_failure(tree, monkeypatch):
    monkeypatch.setattr(mm, "_mount_aliases", lambda *a: [(str(tree.root), str(tree.root))])
    monkeypatch.setattr(mm, "open", lambda *a, **kw: io.StringIO(""), raising=False)
    monkeypatch.setattr(mm, "release_rootfs_exec", Mock(side_effect=MountPropagationError("refused")))
    with pytest.raises(MountPropagationError):
        mm._clean_mount_aliases("/marker", tree.root.stat(), verify=False)


@pytest.mark.parametrize("fail", [False, True])
def test_existing_bind_is_restricted_before_reuse_even_if_optional(tree, monkeypatch, fail):
    monkeypatch.setattr(mm, "is_mounted", lambda *a, **kw: True)
    bind = Mock()
    monkeypatch.setattr(mt, "bind_mount_fd", bind)
    if fail:
        monkeypatch.setattr(mm, "set_propagation", Mock(side_effect=OSError(errno.EPERM, "refused")))
        with pytest.raises(MountRollbackError):
            isolation.apply_bind_mounts(str(tree.root), [(str(tree.root), str(tree.root / "system"))], best_effort_sources=frozenset({str(tree.root)}))
    else:
        isolation.apply_bind_mounts(str(tree.root), [(str(tree.root), str(tree.root / "system"))])
        assert tree.calls == [("protect", 2, mm.MS_REC | mm.MS_SLAVE)]
    bind.assert_not_called()
