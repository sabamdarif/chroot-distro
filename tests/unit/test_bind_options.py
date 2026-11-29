"""Tests for --bind mount-option parsing and safe_mount option handling."""

from unittest.mock import MagicMock, patch

from chroot_distro.commands.login.bindings import get_bindings, select_custom_binds
from chroot_distro.helpers import mount_manager as mm


def test_filter_bind_options_drops_selinux_flags():
    assert mm._filter_bind_options("ro") == "ro"
    assert mm._filter_bind_options("ro,z") == "ro"
    assert mm._filter_bind_options("z") == ""
    assert mm._filter_bind_options("Z,ro,nosuid") == "ro,nosuid"
    assert mm._filter_bind_options("") == ""


def test_selected_binds_use_effective_target_and_last_options(tmp_path):
    root = tmp_path / "rootfs"
    root.mkdir()
    (root / "alias").symlink_to("mount")
    (root / "masked").symlink_to("/dev/pts")
    source = tmp_path / "source"
    source.mkdir()
    replacement = tmp_path / "replacement"
    replacement.mkdir()
    selected = select_custom_binds(str(root), [
        f"{source}:/alias/child:ro", f"{source}:/alias:ro", f"{replacement}:/mount",
        f"{source}:/masked/subtree", f"{source}:/path/..",
    ])
    planned, _ = get_bindings(str(root), resolved_custom_binds=selected)
    assert planned == [(str(replacement), str(root / "mount")), (str(source), str(root / "mount/child"))]
    assert selected[str(root / "mount")] == f"{replacement}:/mount:"
    joined = select_custom_binds(str(root), [f"{source}:/alias:ro"], selected)
    assert joined == selected


def test_safe_mount_no_options_is_single_bind():
    holder = MagicMock()
    holder.call.side_effect = lambda fn, prepare=None: fn()
    with (
        patch("os.path.isdir", return_value=True),
        patch("os.path.exists", return_value=True),
        patch("os.path.realpath", side_effect=lambda p: p),
        patch.object(mm, "is_mounted", return_value=False),
        patch("chroot_distro.helpers.mount_targets.bind_mount_fd") as do_bind,
    ):
        mm.safe_mount("/host/src", "/tmp/rootfs/mnt", rootfs="/tmp/rootfs", holder=holder)
    do_bind.assert_called_once_with("/host/src", "/tmp/rootfs", ["mnt"], want="dir", recursive=False, options="", create=True, rootfs_fd=-1, restrict_propagation=True)


def test_safe_mount_ro_issues_remount():
    holder = MagicMock()
    holder.call.side_effect = lambda fn, prepare=None: fn()
    with (
        patch("os.path.isdir", return_value=True),
        patch("os.path.exists", return_value=True),
        patch("os.path.realpath", side_effect=lambda p: p),
        patch.object(mm, "is_mounted", return_value=False),
        patch("chroot_distro.helpers.mount_targets.bind_mount_fd") as do_bind,
    ):
        mm.safe_mount("/host/src", "/tmp/rootfs/mnt", rootfs="/tmp/rootfs", holder=holder, options="ro")
    do_bind.assert_called_once_with("/host/src", "/tmp/rootfs", ["mnt"], want="dir", recursive=False, options="ro", create=True, rootfs_fd=-1, restrict_propagation=True)


def test_safe_mount_only_selinux_option_skips_remount():
    holder = MagicMock()
    holder.call.side_effect = lambda fn, prepare=None: fn()
    with (
        patch("os.path.isdir", return_value=True),
        patch("os.path.exists", return_value=True),
        patch("os.path.realpath", side_effect=lambda p: p),
        patch.object(mm, "is_mounted", return_value=False),
        patch("chroot_distro.helpers.mount_targets.bind_mount_fd") as do_bind,
    ):
        mm.safe_mount("/host/src", "/tmp/rootfs/mnt", rootfs="/tmp/rootfs", holder=holder, options="z")
    do_bind.assert_called_once_with("/host/src", "/tmp/rootfs", ["mnt"], want="dir", recursive=False, options="", create=True, rootfs_fd=-1, restrict_propagation=True)


def test_safe_mount_recursive_ro_uses_rbind_remount():
    holder = MagicMock()
    holder.call.side_effect = lambda fn, prepare=None: fn()
    with (
        patch("os.path.isdir", return_value=True),
        patch("os.path.exists", return_value=True),
        patch("os.path.realpath", side_effect=lambda p: p),
        patch.object(mm, "is_mounted", return_value=False),
        patch("chroot_distro.helpers.mount_targets.bind_mount_fd") as do_bind,
    ):
        mm.safe_mount("/host/src", "/tmp/rootfs/mnt", rootfs="/tmp/rootfs", holder=holder, recursive=True, options="ro")
    do_bind.assert_called_once_with("/host/src", "/tmp/rootfs", ["mnt"], want="dir", recursive=True, options="ro", create=True, rootfs_fd=-1, restrict_propagation=True)
