"""devpts handling that must never leak into the host /dev/pts.

Single-instance kernels (< 4.7 without CONFIG_DEVPTS_MULTIPLE_INSTANCES) share
one superblock, so mounting devpts reconfigures the host; the host instance
must be reused via bind instead. On multi-instance kernels the fresh devpts
must not propagate a copy back onto the host /dev/pts.
"""

import errno
import os
from unittest.mock import Mock

import pytest

from chroot_distro.commands import kernel_config as kc
from chroot_distro.commands.login.bindings import SpecialMount
from chroot_distro.helpers import isolation
from chroot_distro.helpers import mount_manager as mm
from chroot_distro.helpers import mount_targets


def _devpts_special() -> SpecialMount:
    return SpecialMount(
        fstype="devpts",
        source="devpts",
        target="/dev/pts",
        options="gid=5,mode=620,ptmxmode=0666,newinstance",
        mkdir=True,
        check="",
        optional=False,
    )


@pytest.fixture
def rootfs(tmp_path):
    (tmp_path / "dev" / "pts").mkdir(parents=True)
    return str(tmp_path)


@pytest.fixture
def multi_instance(monkeypatch):
    monkeypatch.setattr(mm, "_devpts_single_instance", lambda: False)


def test_devpts_ebusy_is_not_proof_of_a_private_instance(rootfs, monkeypatch, multi_instance):
    monkeypatch.setattr(mm, "is_mounted", lambda target, holder=None: True)
    monkeypatch.setattr(mm, "_mount_fs_and_options", lambda target: ("devpts", "rw,mode=600"))
    monkeypatch.setattr(mm, "set_propagation", lambda *args: None)

    def fail_ebusy(*args, **kwargs):
        raise OSError(errno.EBUSY, "mount(2): Device or resource busy (EBUSY)")

    monkeypatch.setattr(mount_targets, "mount_filesystem_fd", fail_ebusy)

    with pytest.raises(RuntimeError, match="mounting devpts"):
        mm.apply_special_mount(rootfs, _devpts_special())


def test_devpts_ebusy_without_devpts_at_target_still_raises(rootfs, monkeypatch, multi_instance):
    # EBUSY with something else at the target is a real failure, not the
    # single-instance case; it must not be masked.
    monkeypatch.setattr(mm, "is_mounted", lambda target, holder=None: False)
    monkeypatch.setattr(mm, "_mount_fs_and_options", lambda target: ("", ""))

    def fail_ebusy(*args, **kwargs):
        raise OSError(errno.EBUSY, "mount(2): Device or resource busy (EBUSY)")

    monkeypatch.setattr(mount_targets, "mount_filesystem_fd", fail_ebusy)

    with pytest.raises(RuntimeError, match="mounting devpts"):
        mm.apply_special_mount(rootfs, _devpts_special())


def test_probe_einval_means_single_instance(monkeypatch):
    # Pre-CONFIG kernels reject 'newinstance' with EINVAL ("bogus options");
    # that rejection identifies the single global instance.
    monkeypatch.setattr(kc, "kernel_version_tuple", lambda: (4, 4))
    monkeypatch.setattr(kc.os, "getuid", lambda: 0)

    def fail_einval(*args, **kwargs):
        raise OSError(errno.EINVAL, "mount(2): Invalid argument (EINVAL)")

    import chroot_distro.syscalls.mount as syscalls_mount

    monkeypatch.setattr(syscalls_mount, "native_mount", fail_einval)
    assert kc.probe_devpts_multi_instance() == kc.PROBE_ABSENT


def test_single_instance_never_mounts_devpts(rootfs, monkeypatch):
    monkeypatch.setattr(mm, "_devpts_single_instance", lambda: True)
    monkeypatch.setattr(mm, "is_mounted", lambda target, holder=None: True)
    monkeypatch.setattr(mm, "set_propagation", lambda *args: None)

    def boom(*args, **kwargs):
        raise AssertionError("mount(2) must not be attempted on single-instance devpts")

    monkeypatch.setattr(mount_targets, "mount_filesystem_fd", boom)
    bind = Mock()
    monkeypatch.setattr(mount_targets, "bind_mount_fd", bind)

    assert mm.apply_special_mount(rootfs, _devpts_special()) is True
    assert bind.call_args.args[0] == "/dev/pts"


def test_single_instance_binds_host_pts_when_unmounted(rootfs, monkeypatch):
    monkeypatch.setattr(mm, "_devpts_single_instance", lambda: True)
    monkeypatch.setattr(mm, "is_mounted", lambda target, holder=None: False)
    binds = []

    def record(src, rootfs_arg, parts, **kw):
        binds.append((src, rootfs_arg, list(parts)))

    monkeypatch.setattr(mount_targets, "bind_mount_fd", record)

    assert mm.apply_special_mount(rootfs, _devpts_special()) is True
    assert binds == [("/dev/pts", rootfs, ["dev", "pts"])]


def test_single_instance_binds_host_pts_in_holder(rootfs, monkeypatch):
    monkeypatch.setattr(mm, "_devpts_single_instance", lambda: True)
    monkeypatch.setattr(mm, "is_mounted", lambda target, holder=None: False)
    bind = Mock()
    monkeypatch.setattr(mount_targets, "bind_mount_fd", bind)
    holder = Mock()

    def mount_in_namespace(fn, *, prepare):
        fd = prepare()
        try:
            assert fd >= 0
            return fn(rootfs_fd=fd)
        finally:
            os.close(fd)

    holder.call.side_effect = mount_in_namespace
    assert mm.apply_special_mount(rootfs, _devpts_special(), holder=holder)
    holder.call.assert_called_once()
    bind.assert_called_once()
    assert bind.call_args.args == ("/dev/pts", rootfs, ["dev", "pts"])
    assert bind.call_args.kwargs["rootfs_fd"] >= 0


def test_single_instance_sets_up_legacy_ptmx(rootfs, monkeypatch):
    monkeypatch.setattr(mm, "_devpts_single_instance", lambda: True)
    create = Mock()
    monkeypatch.setattr(mm, "create_dev_nodes", create)

    isolation._ensure_ptmx(rootfs, None, use_userns=False, shared_pts=True)

    create.assert_called_once_with(rootfs, (("ptmx", 5, 2, 0o666),), holder=None, use_userns=False)


def test_private_devpts_links_verified_ptmx(rootfs, monkeypatch, multi_instance):
    path = os.path.join(rootfs, "dev", "pts", "ptmx")
    with open(path, "w") as node:
        os.chmod(path, 0o666)
        monkeypatch.setattr(mount_targets, "open_ptmx", lambda *args, **kwargs: os.dup(node.fileno()))
        isolation._ensure_ptmx(rootfs, None, use_userns=False, shared_pts=False)

    assert os.readlink(os.path.join(rootfs, "dev", "ptmx")) == "pts/ptmx"


def test_stacking_makes_target_private_first(rootfs, monkeypatch, multi_instance):
    # The bind under the fresh devpts is a peer of the host /dev/pts; the
    # stacked mount must not propagate a copy back onto the host.
    monkeypatch.setattr(mm, "is_mounted", lambda target, holder=None: True)
    monkeypatch.setattr(mm, "_mount_fs_and_options", lambda target: ("devpts", "rw,mode=600,ptmxmode=000"))
    calls = []
    monkeypatch.setattr(mm, "set_propagation", lambda target, flags: calls.append((target, flags)))
    monkeypatch.setattr(mount_targets, "mount_filesystem_fd", lambda *a, **kw: True)

    assert mm.apply_special_mount(rootfs, _devpts_special()) is True
    assert len(calls) == 1
    assert calls[0][0].startswith("/proc/self/fd/")
    assert calls[0][1] == mm.MS_PRIVATE


@pytest.mark.parametrize("options,single", [("rw,mode=620", True), ("rw,ptmxmode=000", False)])
def test_old_kernel_devpts_detection_reads_host_options(monkeypatch, options, single):
    monkeypatch.setattr(kc, "kernel_version_tuple", lambda: (3, 10))
    monkeypatch.setattr(mm, "_mount_fs_and_options", lambda target: ("devpts", options))
    monkeypatch.setattr(kc, "probe_devpts_multi_instance", Mock(side_effect=AssertionError("active probe")))
    mm._devpts_single_instance.cache_clear()
    try:
        assert mm._devpts_single_instance() is single
    finally:
        mm._devpts_single_instance.cache_clear()
