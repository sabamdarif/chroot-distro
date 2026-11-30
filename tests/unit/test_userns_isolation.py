"""Tests for Tier A/B user-namespace isolation wiring (plan 02)."""

from __future__ import annotations

from unittest.mock import Mock, mock_open, patch

import pytest

from chroot_distro.commands.login import bindings
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.helpers import isolation
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.helpers import isolation_warnings as iw
from chroot_distro.helpers import namespace as ns
from chroot_distro.syscalls import unshare
from chroot_distro.syscalls._constants import CLONE_NEWUSER

# ── uid/gid map tiers ────────────────────────────────────────────────────────


def test_resolve_userns_map_identity_for_tier_a():
    assert ns.resolve_userns_map(ns.ISOLATION_TIER_USERNS) == ("0 0 65536\n", "0 0 65536\n")


def test_resolve_userns_map_uses_intersection_of_root_ranges(monkeypatch):
    monkeypatch.delenv("CD_SUBID_BASE", raising=False)
    monkeypatch.setattr(ns, "IS_TERMUX", False)
    ranges = Mock(side_effect=[[(100000, 190000)], [(110000, 180000)]])
    monkeypatch.setattr(ns, "_root_subid_ranges", ranges)
    assert ns.resolve_userns_map(ns.ISOLATION_TIER_REMAP) == ("0 110000 65536\n", "0 110000 65536\n")


def test_termux_without_an_explicit_range_uses_identity(monkeypatch):
    monkeypatch.delenv("CD_SUBID_BASE", raising=False)
    monkeypatch.setattr(ns, "IS_TERMUX", True)
    assert ns.resolve_userns_map(ns.ISOLATION_TIER_REMAP) == ("0 0 65536\n", "0 0 65536\n")


def test_local_allocations_require_root_and_valid_id_bounds(tmp_path):
    config = tmp_path / "subuid"
    config.write_bytes(b"root:100000:65536\n0:222222:70000\nuser:300000:90000\nroot:4294967295:65536\n")
    assert ns._root_subid_ranges(str(config)) == [(100000, 165536), (222222, 292222)]


def test_subid_base_env_override(monkeypatch):
    monkeypatch.setenv("CD_SUBID_BASE", "200000")
    assert ns.resolve_userns_map(ns.ISOLATION_TIER_REMAP) == ("0 200000 65536\n", "0 200000 65536\n")


@pytest.mark.parametrize("base", ["not-a-number", "0", "4294901760"])
def test_subid_base_rejects_out_of_range_values(monkeypatch, base):
    monkeypatch.setenv("CD_SUBID_BASE", base)
    with pytest.raises(ChrootDistroError, match="CD_SUBID_BASE"):
        ns.resolve_userns_map(ns.ISOLATION_TIER_REMAP)


# ── setgroups handling in _write_id_mappings ─────────────────────────────────


def test_write_id_mappings_root_does_not_deny_setgroups():
    m = mock_open()
    with patch("chroot_distro.syscalls.unshare.os.getuid", return_value=0), patch("builtins.open", m):
        unshare._write_id_mappings(123, ("0 0 65536\n", "0 0 65536\n"))
    written = [c.args[0] for c in m.call_args_list]
    assert "/proc/123/setgroups" not in written  # root keeps setgroups=allow
    assert "/proc/123/uid_map" in written
    assert "/proc/123/gid_map" in written


def test_write_id_mappings_unprivileged_denies_setgroups():
    m = mock_open()
    with patch("chroot_distro.syscalls.unshare.os.getuid", return_value=1000), patch("builtins.open", m):
        unshare._write_id_mappings(123, ("0 1000 1\n", "0 1000 1\n"))
    written = [c.args[0] for c in m.call_args_list]
    assert "/proc/123/setgroups" in written  # unprivileged must deny


# ── sysfs handling under a user namespace ────────────────────────────────────


def test_special_mounts_skip_fresh_sysfs_under_userns():
    specials = bindings.get_special_mounts("/tmp/rootfs", max_isolation=True, use_userns=True)
    assert not any(sm.fstype == "sysfs" for sm in specials)


def test_special_mounts_keep_fresh_sysfs_without_userns():
    specials = bindings.get_special_mounts("/tmp/rootfs", max_isolation=True, use_userns=False)
    assert any(sm.fstype == "sysfs" for sm in specials)


def test_max_isolation_binds_sys_recursively_under_userns(monkeypatch):
    with patch.object(isolation.mount_manager, "safe_mount") as mount:
        monkeypatch.setattr(bindings, "get_special_mounts", lambda *args, **kw: [])
        monkeypatch.setattr(isolation, "_apply_masked_paths", lambda *args, **kw: None)
        monkeypatch.setattr(isolation, "_ensure_ptmx", lambda *args, **kw: None)
        monkeypatch.setattr(isolation, "_ensure_dev_symlinks", lambda *args, **kw: None)
        isolation.apply_special_mounts("/tmp/rootfs", None, max_isolation=True, minimal=True, use_userns=True)
    assert mount.call_args.args == ("/sys", "/tmp/rootfs/sys")
    assert mount.call_args.kwargs["recursive"] is True
    assert "ro" in mount.call_args.kwargs["options"].split(",")


def test_max_isolation_binds_nothing_without_userns():
    binds, rslave = bindings.get_bindings(rootfs="/tmp/rootfs", max_isolation=True, use_userns=False)
    assert binds == []
    assert rslave == []


def test_bind_is_recursive_sys_and_dev_under_userns():
    assert isolation.bind_is_recursive("/sys", "/r/sys", "/r/run", use_userns=True)
    assert isolation.bind_is_recursive("/dev", "/r/dev", "/r/run", use_userns=True)
    # Without a userns, /sys is a plain (non-recursive) bind.
    assert not isolation.bind_is_recursive("/sys", "/r/sys", "/r/run", use_userns=False)


# ── warnings / tier reporting ────────────────────────────────────────────────


def test_emit_warnings_replaces_userns_line_when_mounts_rejected(capsys):
    # CLONE_NEWUSER missing because in-userns mounts were rejected: the generic
    # "not available" line is suppressed in favour of the specific note.
    iw.emit_isolation_warnings(0, CLONE_NEWUSER, 0, userns_mounts_ok=False)
    err = capsys.readouterr().err
    assert "rejects" in err
    assert "User namespace (CLONE_NEWUSER) not available" not in err
