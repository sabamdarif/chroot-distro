"""Holder records stay beneath one pinned runtime directory."""

import contextlib
import errno
import os
import stat
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from chroot_distro import paths
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.helpers import holder_state, isolation
from chroot_distro.helpers import namespace as ns
from chroot_distro.syscalls._constants import CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER
from chroot_distro.syscalls.unshare import HolderIdmapError, HolderPids


READERS = {
    "holder.flags": ns._read_holder_flags,
    "holder.maxiso": ns.holder_is_max_isolation,
    "isolation.mode": ns.read_isolation_mode,
}


@pytest.fixture
def state(tmp_path, monkeypatch):
    runtime = tmp_path / "anchor/chroot-distro"
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(runtime))
    monkeypatch.setattr(paths, "IS_TERMUX", False)
    directory = runtime / "data/box"
    directory.mkdir(parents=True)
    protected = tmp_path / "protected"
    protected.mkdir(mode=0o700)

    @contextlib.contextmanager
    def authority(**kwargs):
        fd = os.open(protected, os.O_RDONLY | os.O_DIRECTORY)
        try:
            yield fd
        finally:
            os.close(fd)

    monkeypatch.setattr(holder_state, "authority", authority)
    monkeypatch.setattr(holder_state, "boot_id", lambda: "fixture-boot")
    return directory


@pytest.fixture
def spawned(tmp_path, monkeypatch):
    proc = tmp_path / "proc"
    proc.mkdir()

    def start(flags, *, rootfs, on_ready, **_):
        (proc / "root").unlink(missing_ok=True)
        (proc / "root").symlink_to(rootfs or "/")
        on_ready(4321)
        return HolderPids(4321, 4320)

    def ids(fd, flags):
        device = 1 if os.path.samestat(os.fstat(fd), proc.stat()) else 2
        return {flag: (device, flag) for flag in (CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER) if flags & flag}

    spawn = Mock(side_effect=start)
    monkeypatch.setattr(ns, "create_holder_process", spawn)
    monkeypatch.setattr(ns, "probe_unshare_flags", lambda: CLONE_NEWNS)
    monkeypatch.setattr(holder_state, "open_process", lambda pid: os.open(proc, os.O_RDONLY | os.O_DIRECTORY))
    monkeypatch.setattr(holder_state, "start_ticks", lambda fd: 12)
    monkeypatch.setattr(holder_state, "namespace_ids", ids)
    monkeypatch.setattr(ns.os, "waitpid", Mock(return_value=(4320, 0)))
    return spawn


def plant(entry, victim, kind, make_hardlink):
    if kind == "symlink":
        entry.symlink_to(victim)
    else:
        make_hardlink(victim, entry)


@pytest.mark.parametrize("name", READERS)
@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "directory"])
def test_reads_refuse_unsafe_entries(state, tmp_path, name, kind, make_hardlink):
    victim = tmp_path / "host"
    victim.write_text("KEEP")
    entry = state / name
    if kind == "fifo":
        os.mkfifo(entry)
    elif kind == "directory":
        entry.mkdir()
    else:
        plant(entry, victim, kind, make_hardlink)
    with pytest.raises(ChrootDistroError) as exc:
        READERS[name]("box")
    assert not isinstance(exc.value, ns.NamespaceError)
    assert victim.read_text() == "KEEP"
    assert entry.lstat()


@pytest.mark.parametrize("name", ["holder.pid", *READERS])
@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_publication_replaces_links(state, tmp_path, spawned, name, kind, make_hardlink):
    victim = tmp_path / "host"
    victim.write_text("KEEP")
    if name == "isolation.mode":
        plant(state / name, victim, kind, make_hardlink)
        ns.write_isolation_mode("box", ns.ISOLATION_MODE_NAMESPACE)
    else:
        start = spawned.side_effect

        def spawn(*args, **kwargs):
            plant(state / name, victim, kind, make_hardlink)
            return start(*args, **kwargs)

        spawned.side_effect = spawn
        ns.acquire_holder("box", rootfs="/")
    assert victim.read_text() == "KEEP"
    assert not (state / name).is_symlink()
    assert not os.path.samestat(victim.stat(), (state / name).stat())
    assert stat.S_IMODE((state / name).stat().st_mode) == 0o600


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_cleanup_unlinks_entries_without_touching_targets(state, tmp_path, kind, make_hardlink):
    victim = tmp_path / "host"
    victim.write_text("KEEP")
    for name in READERS:
        plant(state / name, victim, kind, make_hardlink)
    ns._remove_holder_state("box")
    ns.clear_isolation_mode("box")
    assert not list(state.iterdir())
    assert victim.read_text() == "KEEP"


@pytest.mark.parametrize("payload", [b"\xff", b"x" * 4097])
def test_malformed_records_are_bounded(state, payload):
    for name in READERS:
        (state / name).write_bytes(payload)
    assert ns._read_holder_flags("box") == CLONE_NEWNS
    assert ns.read_isolation_mode("box") is None
    assert not ns.holder_is_max_isolation("box")


def test_read_size_boundary_and_legacy_records(state, monkeypatch):
    (state / "isolation.mode").write_text(" " * (4096 - 4) + "host")
    assert ns.read_isolation_mode("box") == "host"
    (state / "holder.flags").write_text("--mount --pid")
    assert ns._read_holder_flags("box") == CLONE_NEWNS | CLONE_NEWPID
    (state / "holder.maxiso").write_text("1")
    assert ns.holder_is_max_isolation("box")


def test_missing_state_lookup_and_cleanup_do_not_create_directories(state):
    for reader in READERS.values():
        reader("missing")
    assert ns.get_live_holder("missing") is None
    ns.release_holder("missing")
    ns._remove_holder_state("missing")
    ns.clear_isolation_mode("missing")
    assert sorted(p.name for p in state.parent.iterdir()) == ["box"]


@pytest.mark.parametrize("termux,part", [
    (False, "runtime"), (False, "data"), (False, "container"),
    (True, "var"), (True, "lib"), (True, "runtime"), (True, "data"), (True, "container"),
])
def test_directory_walk_refuses_planted_parents(state, tmp_path, monkeypatch, termux, part):
    anchor = tmp_path / "platform"
    anchor.mkdir()
    runtime = anchor / ("var/lib/chroot-distro" if termux else "chroot-distro")
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(runtime))
    monkeypatch.setattr(paths, "IS_TERMUX", termux)
    monkeypatch.setattr(paths, "TERMUX_PREFIX", str(anchor))
    target = {
        "var": anchor / "var", "lib": anchor / "var/lib", "runtime": runtime,
        "data": runtime / "data", "container": runtime / "data/box",
    }[part]
    target.parent.mkdir(parents=True, exist_ok=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "isolation.mode").write_text("KEEP")
    target.symlink_to(outside, target_is_directory=True)
    for operation in (
        lambda: ns.write_isolation_mode("box", "namespace"),
        lambda: ns.read_isolation_mode("box"),
        lambda: ns.clear_isolation_mode("box"),
        lambda: ns._remove_holder_state("box"),
    ):
        with pytest.raises(ChrootDistroError):
            operation()
    assert [p.name for p in outside.iterdir()] == ["isolation.mode"]
    assert (outside / "isolation.mode").read_text() == "KEEP"


@pytest.mark.parametrize("termux", [False, True])
def test_platform_anchor_alias_remains_supported(state, tmp_path, monkeypatch, termux):
    actual = tmp_path / "actual"
    actual.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(actual, target_is_directory=True)
    suffix = "var/lib/chroot-distro" if termux else "chroot-distro"
    monkeypatch.setattr(paths, "IS_TERMUX", termux)
    monkeypatch.setattr(paths, "TERMUX_PREFIX", str(alias))
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(alias / suffix))
    ns.write_isolation_mode("box", "host")
    assert (actual / suffix / "data/box/isolation.mode").read_text() == "host"


@pytest.mark.parametrize("part", ["runtime", "data", "container"])
def test_borrowed_pin_survives_parent_swap(state, tmp_path, part):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "isolation.mode").write_text("KEEP")
    target = {"runtime": state.parent.parent, "data": state.parent, "container": state}[part]
    saved = tmp_path / "saved"
    with ns._state_dir("box") as fd:
        target.rename(saved)
        target.symlink_to(outside, target_is_directory=True)
        ns.write_isolation_mode("box", "host", state_fd=fd)
        ns._write_holder_flags("box", CLONE_NEWNS, state_fd=fd)
        assert ns.read_isolation_mode("box", state_fd=fd) == "host"
        assert ns._read_holder_flags("box", state_fd=fd) == CLONE_NEWNS
        ns._remove_holder_state("box", state_fd=fd)
        ns.clear_isolation_mode("box", state_fd=fd)
        assert not os.listdir(fd)
    assert (outside / "isolation.mode").read_text() == "KEEP"


@pytest.mark.parametrize("record", ["holder.pid", "holder.flags", "holder.maxiso"])
@pytest.mark.parametrize("failure_type", [OSError, KeyboardInterrupt])
def test_failed_publication_kills_and_reaps_new_holder(state, spawned, monkeypatch, record, failure_type):
    original = ns.os.replace
    failure = failure_type(errno.EIO, "publication failed")

    def replace(src, dest, **kwargs):
        if dest == record:
            raise failure
        return original(src, dest, **kwargs)

    monkeypatch.setattr(ns.os, "replace", replace)
    expected = ChrootDistroError if failure_type is OSError else KeyboardInterrupt
    with pytest.raises(expected) as exc:
        ns.acquire_holder("box", rootfs="/")
    if failure_type is OSError:
        assert exc.value.__cause__ is failure
        assert not isinstance(exc.value, ns.NamespaceError)
    else:
        assert exc.value is failure
    assert not list((state.parents[2].parent / "protected").iterdir())
    assert not list(state.iterdir())


def test_untrusted_holder_hint_never_authorizes_lookup_or_signals(state, monkeypatch):
    (state / "holder.pid").write_text("4321\n\ncustom\n")
    open_process = Mock(side_effect=AssertionError("untrusted holder was opened"))
    monkeypatch.setattr(holder_state, "open_process", open_process)
    assert ns.get_live_holder("box") is None
    ns.release_holder("box")
    assert (state / "holder.pid").exists()
    open_process.assert_not_called()


def test_release_ignores_a_replacement_generation(state, spawned, monkeypatch):
    old = ns.acquire_holder("box")
    stop = Mock()
    monkeypatch.setattr(holder_state, "stop", stop)
    ns.release_holder("box", old)
    new = ns.acquire_holder("box")
    ns.write_isolation_mode("box", ns.ISOLATION_MODE_NAMESPACE, holder=new)
    ns.release_holder("box", old)
    stop.assert_called_once()
    assert ns.get_live_holder("box").record == new.record
    assert ns.read_isolation_mode("box") == ns.ISOLATION_MODE_NAMESPACE


@pytest.mark.parametrize("rootfs", [None, "/"])
def test_idmap_attempt_uses_real_rootfs_without_global_probe(state, spawned, monkeypatch, rootfs):
    monkeypatch.setattr(ns, "probe_unshare_flags", lambda: CLONE_NEWNS | CLONE_NEWUSER)
    monkeypatch.setenv("CD_SUBID_BASE", "100000")
    monkeypatch.setattr(ns, "_idmapped_mounts_supported", Mock(return_value=False))
    clone = Mock(return_value=42)
    monkeypatch.setattr(ns, "_open_rootfs_clone", clone)
    assert ns.acquire_holder("box", rootfs=rootfs).ns_flags & CLONE_NEWUSER
    assert spawned.call_args.kwargs["idmap_tree_fd"] == (42 if rootfs is not None else -1)
    assert spawned.call_args.kwargs["id_map"][0] == (
        "0 100000 65536\n" if rootfs is not None else "0 0 65536\n"
    )
    assert clone.called == (rootfs is not None)


def test_idmap_failure_retries_with_identity_map(state, spawned, monkeypatch):
    monkeypatch.setattr(ns, "probe_unshare_flags", lambda: CLONE_NEWNS | CLONE_NEWUSER)
    monkeypatch.setenv("CD_SUBID_BASE", "100000")
    monkeypatch.setattr(ns, "_open_rootfs_clone", lambda path: os.open("/", os.O_RDONLY))
    start = spawned.side_effect

    def fallback(*args, **kwargs):
        if kwargs["idmap_tree_fd"] >= 0:
            raise HolderIdmapError("test refusal")
        return start(*args, **kwargs)

    spawned.side_effect = fallback
    assert ns.acquire_holder("box", rootfs="/").ns_flags & CLONE_NEWUSER
    assert spawned.call_count == 2
    assert spawned.call_args.kwargs["id_map"][0] == "0 0 65536\n"


@pytest.mark.parametrize("wrapper", [isolation.namespace_session, isolation.max_isolation_session])
def test_build_lifecycle_keeps_pin_across_directory_replacement(state, tmp_path, spawned, monkeypatch, wrapper):
    original_finalize = isolation.finalize_holder
    saved = tmp_path / "saved"
    stop = Mock()
    monkeypatch.setattr(holder_state, "stop", stop)

    def finalize(holder, key, **kwargs):
        state.rename(saved)
        state.mkdir()
        (state / "holder.pid").write_text("unrelated")
        (state / "isolation.mode").write_text("KEEP")
        original_finalize(holder, key, **kwargs)

    monkeypatch.setattr(ns, "probe_unshare_flags", lambda: CLONE_NEWNS)
    monkeypatch.setattr(isolation, "probe_isolation", lambda: SimpleNamespace(missing_mandatory=False, has_userns=False))
    monkeypatch.setattr(isolation, "finalize_holder", finalize)
    monkeypatch.setattr(ns, "make_mount_private", lambda holder: True)
    monkeypatch.setattr(isolation, "write_resolv_conf", lambda root, **kw: None)
    monkeypatch.setattr(isolation, "apply_special_mounts", lambda *args, **kwargs: None)
    monkeypatch.setattr(isolation.mount_manager, "unmount_all", lambda *args, **kwargs: None)
    monkeypatch.setattr("chroot_distro.commands.login.bindings.get_bindings", lambda **kwargs: ([], []))
    rootfs = tmp_path / "rootfs"
    rootfs.mkdir()
    with wrapper("box", str(rootfs)) as holder:
        assert holder.pid == 4321
        assert (saved / "isolation.mode").read_text() == "namespace"
    stop.assert_called_once()
    assert not list(saved.iterdir())
    assert (state / "holder.pid").read_text() == "unrelated"
    assert (state / "isolation.mode").read_text() == "KEEP"


@pytest.mark.parametrize("wrapper", [isolation.namespace_session, isolation.max_isolation_session])
def test_build_state_error_never_falls_back(state, monkeypatch, wrapper):
    error = ChrootDistroError("unsafe state")
    holder = SimpleNamespace(pid=4321)
    monkeypatch.setattr(isolation, "probe_isolation", lambda: SimpleNamespace(missing_mandatory=False, has_userns=False))
    monkeypatch.setattr(ns, "acquire_holder", Mock(return_value=holder))
    monkeypatch.setattr(isolation, "finalize_holder", Mock(side_effect=error))
    teardown = Mock()
    monkeypatch.setattr(isolation, "_teardown", teardown)
    with pytest.raises(ChrootDistroError) as exc:
        with wrapper("box", "unused"):
            pytest.fail("storage failure fell back to an unisolated build")
    assert exc.value is error
    teardown.assert_called_once()
