"""Unit tests for native namespace isolation helpers."""

import os
import signal
from unittest.mock import ANY, MagicMock, mock_open, patch

import pytest

from chroot_distro import paths
from chroot_distro.exceptions import MountError
from chroot_distro.helpers import namespace as ns
from chroot_distro.syscalls._constants import (
    CLONE_NEWCGROUP,
    CLONE_NEWIPC,
    CLONE_NEWNS,
    CLONE_NEWPID,
    CLONE_NEWUTS,
    MS_PRIVATE,
    MS_REC,
)
from chroot_distro.syscalls.unshare import HolderPids

@pytest.fixture(autouse=True)
def namespace_state(tmp_path, monkeypatch):
    runtime = tmp_path / "runtime"
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(runtime))
    monkeypatch.setattr(paths, "IS_TERMUX", False)
    state = runtime / "data/alpine"
    state.mkdir(parents=True)
    return state


# ---------------------------------------------------------------------------
# CD_USE_NS environment detection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["1", "true", "TRUE", "Yes", "on", "  on  "])
def test_use_ns_env_enabled_truthy(value):
    with patch.dict("os.environ", {"CD_USE_NS": value}, clear=True):
        assert ns.use_ns_env_enabled() is True


@pytest.mark.parametrize("value", ["", "0", "false", "no", "off", "random"])
def test_use_ns_env_enabled_falsy(value):
    with patch.dict("os.environ", {"CD_USE_NS": value}, clear=True):
        assert ns.use_ns_env_enabled() is False


def test_use_ns_env_enabled_unset():
    with patch.dict("os.environ", {}, clear=True):
        assert ns.use_ns_env_enabled() is False


def test_should_use_namespaces_isolated_flag_without_env():
    with patch.dict("os.environ", {}, clear=True):
        assert ns.should_use_namespaces(True) is True
        assert ns.should_use_namespaces(False) is False


def test_should_use_namespaces_env_enables_without_flag():
    with patch.dict("os.environ", {"CD_USE_NS": "1"}, clear=True):
        assert ns.should_use_namespaces(False) is True


# ---------------------------------------------------------------------------
# Namespace probing
# ---------------------------------------------------------------------------


@patch("chroot_distro.helpers.namespace._probe_ns_support")
def test_probe_unshare_flags_requires_mount(mock_probe):
    # If CLONE_NEWNS is not supported, it must raise NamespaceError.
    mock_probe.return_value = CLONE_NEWPID
    with pytest.raises(ns.NamespaceError, match="Mount namespace"):
        ns.probe_unshare_flags()

    # Otherwise it returns the supported mask.
    mock_probe.return_value = CLONE_NEWNS | CLONE_NEWPID
    assert ns.probe_unshare_flags() == CLONE_NEWNS | CLONE_NEWPID


@patch("chroot_distro.helpers.namespace._idmapped_mounts_supported", return_value=False)
@patch("chroot_distro.helpers.namespace._userns_mounts_ok_cached", return_value=True)
@patch("chroot_distro.helpers.namespace._probe_ns_support")
def test_probe_and_report_namespaces_tiered(mock_probe, mock_userns_ok, mock_idmap):
    # Simulate a kernel that supports mount, pid, uts, ipc but NOT user or cgroup.
    from chroot_distro.syscalls._constants import CLONE_NEWUSER

    mock_probe.return_value = CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC
    result = ns.probe_and_report_namespaces()
    assert result.missing_mandatory == 0
    assert result.missing_recommended == 0
    assert result.missing_enhancements & CLONE_NEWUSER
    assert result.missing_enhancements & CLONE_NEWCGROUP
    assert result.has_userns is False
    assert result.isolation_tier == ns.ISOLATION_TIER_CAPDROP

    # Full flags, userns mounts work, no idmapped mounts -> Tier A (identity).
    mock_probe.return_value = CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWCGROUP
    result = ns.probe_and_report_namespaces()
    assert result.missing_mandatory == 0
    assert result.missing_recommended == 0
    assert result.missing_enhancements == 0
    assert result.has_userns is True
    assert result.userns_mounts_ok is True
    assert result.isolation_tier == ns.ISOLATION_TIER_USERNS
    assert result.id_map() == ("0 0 65536\n", "0 0 65536\n")

    # userns supported by the kernel but mounts inside it are rejected ->
    # CLONE_NEWUSER dropped, fall back to the capability-drop tier.
    mock_userns_ok.return_value = False
    result = ns.probe_and_report_namespaces()
    assert result.has_userns is False
    assert result.userns_mounts_ok is False
    assert result.isolation_tier == ns.ISOLATION_TIER_CAPDROP

    # Full flags + userns mounts ok + idmapped mounts available: the gate is
    # on, so the same host resolves to Tier B (a max-isolation holder will
    # idmap its rootfs; the tier reported here is the map the holder uses).
    mock_userns_ok.return_value = True
    mock_idmap.return_value = True
    result = ns.probe_and_report_namespaces()
    assert result.has_userns is True
    assert result.idmapped_mounts is True
    assert result.isolation_tier == ns.ISOLATION_TIER_REMAP
    assert result.id_map() == ("0 100000 65536\n", "0 100000 65536\n")

    # Gate off (a build with the idmap handshake disabled) keeps Tier A.
    with patch.object(ns, "_TIER_B_ROOTFS_IDMAP_READY", False):
        result = ns.probe_and_report_namespaces()
        assert result.isolation_tier == ns.ISOLATION_TIER_USERNS


# ---------------------------------------------------------------------------
# Namespace helper operations
# ---------------------------------------------------------------------------


def test_set_namespace_hostname_skips_without_uts():
    holder = MagicMock(container_name="alpine", ns_flags=CLONE_NEWNS | CLONE_NEWPID)
    with patch("chroot_distro.helpers.namespace._read_holder_flags", return_value=CLONE_NEWNS | CLONE_NEWPID):
        assert ns.set_namespace_hostname(holder, "alpine") is False


def test_set_namespace_hostname_success():
    holder = MagicMock(container_name="alpine", pid=123, ns_flags=CLONE_NEWUTS)
    holder.call.return_value = b""
    with patch("chroot_distro.helpers.namespace._read_holder_flags", return_value=CLONE_NEWUTS):
        assert ns.set_namespace_hostname(holder, "myhost") is True

    holder.call.assert_called_once()


def test_set_namespace_hostname_reports_a_failed_call():
    holder = MagicMock(container_name="alpine", pid=123, ns_flags=CLONE_NEWUTS)
    holder.call.return_value = None
    with patch("chroot_distro.helpers.namespace._read_holder_flags", return_value=CLONE_NEWUTS):
        assert ns.set_namespace_hostname(holder, "myhost") is False


def test_make_mount_private_success():
    holder = MagicMock()
    # It tries rprivate first.
    holder.do_set_propagation.return_value = None
    assert ns.make_mount_private(holder) is True
    holder.do_set_propagation.assert_called_once_with("/", MS_REC | MS_PRIVATE)


def test_make_mount_private_falls_back():
    holder = MagicMock()
    # First attempt (rprivate) fails, second (private) succeeds.
    holder.do_set_propagation.side_effect = [OSError("rprivate rejected"), None]
    assert ns.make_mount_private(holder) is True
    assert holder.do_set_propagation.call_count == 2


def test_make_mount_private_returns_false_when_all_fail():
    holder = MagicMock()
    holder.do_set_propagation.side_effect = OSError("failed")
    assert ns.make_mount_private(holder) is False


def test_holder_umount_never_runs_after_join_fails(monkeypatch):
    from chroot_distro.syscalls import nsenter

    class ChildExit(BaseException):
        pass

    holder = ns.NamespaceHolder(pid=123, ns_flags=CLONE_NEWNS, container_name="box")
    monkeypatch.setattr(ns.NamespaceHolder, "_live_ns_flags", lambda self: CLONE_NEWNS)
    monkeypatch.setattr(nsenter, "enter_namespaces", MagicMock(side_effect=OSError("join refused")))
    monkeypatch.setattr(ns.os, "fork", lambda: 0)

    def child_exit(status):
        raise ChildExit(status)

    monkeypatch.setattr(ns.os, "_exit", child_exit)
    with patch.object(ns, "native_umount") as unmount, pytest.raises(ChildExit, match="1"):
        holder.do_umount("/rootfs/dev")
    unmount.assert_not_called()


def test_holder_umount_reports_a_signaled_child(monkeypatch):
    holder = ns.NamespaceHolder(pid=123, ns_flags=CLONE_NEWNS, container_name="box")
    monkeypatch.setattr(ns.NamespaceHolder, "_live_ns_flags", lambda self: CLONE_NEWNS)
    monkeypatch.setattr(ns.os, "fork", lambda: 321)
    monkeypatch.setattr(ns.os, "waitpid", lambda pid, options: (pid, signal.SIGKILL))
    with pytest.raises(MountError, match="failed in namespace"):
        holder.do_umount("/rootfs/dev")


# ---------------------------------------------------------------------------
# Holder state and lifecycle
# ---------------------------------------------------------------------------


@patch("chroot_distro.helpers.namespace.filter_accessible_namespaces", return_value=CLONE_NEWNS)
@patch("chroot_distro.helpers.namespace._pid_alive", return_value=True)
@patch("chroot_distro.helpers.namespace._read_holder_flags", return_value=CLONE_NEWNS)
@patch("chroot_distro.helpers.namespace._read_holder_pid", return_value=42)
def test_get_live_holder(mock_read_pid, mock_read_flags, mock_alive, mock_filter):
    holder = ns.get_live_holder("alpine")
    assert holder is not None
    assert holder.pid == 42
    assert holder.ns_flags == CLONE_NEWNS


@patch("chroot_distro.helpers.namespace.get_live_holder")
@patch("chroot_distro.helpers.namespace._create_holder")
@patch("chroot_distro.helpers.namespace.probe_unshare_flags", return_value=CLONE_NEWNS)
def test_acquire_holder_reuses_existing(mock_probe, mock_create, mock_get):
    existing = MagicMock(pid=99)
    mock_get.return_value = existing
    assert ns.acquire_holder("alpine") is existing
    mock_create.assert_not_called()


@patch("chroot_distro.helpers.namespace._remove_holder_state")
@patch("chroot_distro.helpers.namespace._read_holder_pid", return_value=100)
@patch("chroot_distro.helpers.namespace.os.kill")
def test_release_holder(mock_kill, mock_read, mock_remove):
    ns.release_holder("alpine")
    mock_kill.assert_any_call(100, signal.SIGTERM)
    mock_remove.assert_called_once_with("alpine", state_fd=ANY)


@patch("chroot_distro.helpers.namespace.create_holder_process")
@patch("chroot_distro.helpers.namespace.filter_accessible_namespaces")
@patch("chroot_distro.helpers.namespace._remove_holder_state")
@patch("chroot_distro.helpers.namespace._pid_alive", return_value=True)
def test_create_holder_success(mock_alive, mock_remove, mock_filter, mock_create):
    mock_create.return_value = HolderPids(holder=555, launcher=554)
    mock_filter.return_value = CLONE_NEWNS | CLONE_NEWPID

    with (
        patch("chroot_distro.helpers.namespace._get_process_start_time", return_value=12345.67),
    ):
        holder = ns._create_holder("alpine", CLONE_NEWNS | CLONE_NEWPID, rootfs="/tmp/rootfs")

    assert holder.pid == 555
    assert holder.launcher_pid == 554
    assert holder.ns_flags == CLONE_NEWNS | CLONE_NEWPID
    mock_create.assert_called_once_with(
        CLONE_NEWNS | CLONE_NEWPID, rootfs="/tmp/rootfs", id_map=None, idmap_tree_fd=-1
    )


# ── Tier B: _create_holder picks the idmapped path only with a rootfs ─────────────
@patch("chroot_distro.helpers.namespace.create_holder_process")
@patch("chroot_distro.helpers.namespace.filter_accessible_namespaces")
@patch("chroot_distro.helpers.namespace._remove_holder_state")
@patch("chroot_distro.helpers.namespace._pid_alive", return_value=True)
def test_create_holder_tier_b_uses_clone_and_subordinate_map(
    mock_alive, mock_remove, mock_filter, mock_create
):
    from unittest.mock import MagicMock

    import chroot_distro.syscalls._constants as _c

    mock_create.return_value = HolderPids(holder=556, launcher=555)
    mock_filter.return_value = CLONE_NEWNS | CLONE_NEWPID | _c.CLONE_NEWUSER

    with (
        patch("chroot_distro.helpers.namespace._get_process_start_time", return_value=12345.67),
        patch("chroot_distro.helpers.namespace._idmapped_mounts_supported", return_value=True),
        patch("chroot_distro.helpers.namespace._open_rootfs_clone", return_value=42) as mock_clone,
    ):
        holder = ns._create_holder(
            "alpine",
            CLONE_NEWNS | CLONE_NEWPID | _c.CLONE_NEWUSER,
            rootfs="/tmp/rootfs",
        )
    mock_clone.assert_called_once_with("/tmp/rootfs")
    kwargs = mock_create.call_args.kwargs
    assert kwargs["idmap_tree_fd"] == 42
    assert kwargs["id_map"] == ("0 100000 65536\n", "0 100000 65536\n")
    assert holder.pid == 556


@patch("chroot_distro.helpers.namespace.create_holder_process")
@patch("chroot_distro.helpers.namespace.filter_accessible_namespaces")
@patch("chroot_distro.helpers.namespace._remove_holder_state")
@patch("chroot_distro.helpers.namespace._pid_alive", return_value=True)
def test_create_holder_tier_b_needs_rootfs(mock_alive, mock_remove, mock_filter, mock_create):
    import chroot_distro.syscalls._constants as _c

    mock_create.return_value = HolderPids(holder=557, launcher=556)
    mock_filter.return_value = CLONE_NEWNS | CLONE_NEWPID | _c.CLONE_NEWUSER
    with (
        patch("chroot_distro.helpers.namespace._get_process_start_time", return_value=12345.67),
        patch("chroot_distro.helpers.namespace._idmapped_mounts_supported", return_value=True),
        patch("chroot_distro.helpers.namespace._open_rootfs_clone") as mock_clone,
    ):
        ns._create_holder("alpine", CLONE_NEWNS | CLONE_NEWPID | _c.CLONE_NEWUSER)
    mock_clone.assert_not_called()
    kwargs = mock_create.call_args.kwargs
    assert kwargs["idmap_tree_fd"] == -1
    # No rootfs means Tier A even with idmapped mounts available.
    assert kwargs["id_map"] == ("0 0 65536\n", "0 0 65536\n")


@patch("chroot_distro.helpers.namespace.create_holder_process")
@patch("chroot_distro.helpers.namespace.filter_accessible_namespaces")
@patch("chroot_distro.helpers.namespace._remove_holder_state")
@patch("chroot_distro.helpers.namespace._pid_alive", return_value=True)
def test_create_holder_idmap_failure_falls_back_to_tier_a(
    mock_alive, mock_remove, mock_filter, mock_create
):
    import chroot_distro.syscalls._constants as _c
    from chroot_distro.syscalls.unshare import HolderIdmapError

    mock_create.return_value = HolderPids(holder=558, launcher=557)
    mock_filter.return_value = CLONE_NEWNS | CLONE_NEWPID | _c.CLONE_NEWUSER
    mock_create.side_effect = [
        HolderIdmapError("setattr failed"),
        HolderPids(holder=558, launcher=557),
    ]
    closed = []
    real_close = os.close

    def close(fd):
        closed.append(fd)
        if fd != 42:
            real_close(fd)
    with (
        patch("chroot_distro.helpers.namespace._get_process_start_time", return_value=12345.67),
        patch("chroot_distro.helpers.namespace._idmapped_mounts_supported", return_value=True),
        patch("chroot_distro.helpers.namespace._open_rootfs_clone", return_value=42),
        patch("chroot_distro.helpers.namespace.os.close", side_effect=close),
    ):
        ns._create_holder(
            "alpine",
            CLONE_NEWNS | CLONE_NEWPID | _c.CLONE_NEWUSER,
            rootfs="/tmp/rootfs",
        )
    # The failed attempt's clone fd is closed before the Tier A retry.
    assert 42 in closed
    assert mock_create.call_count == 2
    retry_kwargs = mock_create.call_args.kwargs
    assert retry_kwargs["idmap_tree_fd"] == -1
    assert retry_kwargs["id_map"] == ("0 0 65536\n", "0 0 65536\n")


def test_holder_uid_map_base_reads_map():
    with patch("builtins.open", mock_open(read_data="0 100000 65536\n")):
        assert ns.holder_uid_map_base(4242) == 100000
    with patch("builtins.open", mock_open(read_data="0 0 65536\n")):
        assert ns.holder_uid_map_base(4242) == 0
    with patch("builtins.open", side_effect=OSError("no such pid")):
        assert ns.holder_uid_map_base(4242) is None


def test_check_isolation_conflicts_blocks_tier_b_adoption():
    holder = MagicMock()
    holder.pid = 4242
    with (
        patch("chroot_distro.helpers.namespace.get_live_holder", return_value=holder),
        patch("chroot_distro.helpers.namespace.read_isolation_mode", return_value=ns.ISOLATION_MODE_NAMESPACE),
        patch("chroot_distro.helpers.namespace.holder_uid_map_base", return_value=100000),
    ):
        with pytest.raises(ns.NamespaceError, match="Tier B"):
            ns.check_isolation_conflicts(
                "alpine", use_namespaces=True, host_mounts_exist=False, max_isolation=False
            )
        # A max-isolation session adopts the same holder fine.
        ns.check_isolation_conflicts(
            "alpine", use_namespaces=True, host_mounts_exist=False, max_isolation=True
        )
