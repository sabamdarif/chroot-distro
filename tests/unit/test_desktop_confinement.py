"""Desktop setup writes through pinned guest parents and validates cookie sources."""

import contextlib
import errno
import os
import stat
from types import SimpleNamespace

import pytest

from chroot_distro import atomic
from chroot_distro.helpers import nvidia, xauthority


def entries(cookie=b"fixture-cookie"):
    return [
        xauthority.XauthEntry(xauthority.FAMILY_LOCAL, b"", b"1", b"MIT-MAGIC-COOKIE-1", cookie),
        xauthority.XauthEntry(xauthority.FAMILY_LOCAL, b"", b"2", b"MIT-MAGIC-COOKIE-1", b"other-display"),
    ]


@pytest.fixture
def desktop(tmp_path, monkeypatch):
    root = tmp_path / "guest"
    (root / "etc").mkdir(parents=True)
    return SimpleNamespace(root=root)


def setup_wsl(desktop):
    root_fd = os.open(desktop.root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        nvidia.setup_ldconfig_for_wsl(root_fd)
    finally:
        os.close(root_fd)


def wsl_conf(root):
    return root / "etc/ld.so.conf.d/wsl-nvidia.conf"


@pytest.mark.parametrize("alias", ["state/etc", "/state/etc"])
def test_wsl_parent_alias_resolves_inside_root(desktop, alias):
    (desktop.root / "state").mkdir()
    parent = desktop.root / "etc"
    parent.rename(desktop.root / "state/etc")
    parent.symlink_to(alias)
    setup_wsl(desktop)
    dest = wsl_conf(desktop.root / "state")
    assert dest.read_text() == "/usr/lib/wsl/lib\n"
    assert stat.S_IMODE(dest.stat().st_mode) == 0o644


def test_wsl_external_parent_symlink_cannot_redirect_write(desktop, tmp_path):
    outside = tmp_path / "host"
    outside.mkdir()
    parent = desktop.root / "etc"
    parent.rmdir()
    parent.symlink_to(outside)
    setup_wsl(desktop)
    assert list(outside.iterdir()) == []
    assert (desktop.root / str(outside).lstrip("/") / "ld.so.conf.d/wsl-nvidia.conf").is_file()


@pytest.mark.parametrize("part", ["parent", "root"])
def test_wsl_replacement_during_resolution_stays_confined(desktop, tmp_path, monkeypatch, part):
    real_resolve = nvidia.safe_resolve_parts_at
    victim = desktop.root / "etc" if part == "parent" else desktop.root
    saved = tmp_path / "saved"
    outside = tmp_path / "host"
    outside.mkdir()

    def resolve(fd, parts):
        result = real_resolve(fd, parts)
        victim.rename(saved)
        victim.symlink_to(outside)
        return result

    monkeypatch.setattr(nvidia, "safe_resolve_parts_at", resolve)
    setup_wsl(desktop)
    assert list(outside.iterdir()) == []
    if part == "root":
        assert wsl_conf(saved).is_file()
    else:
        assert not list(saved.iterdir())


def test_wsl_does_not_write_through_a_mount(desktop, monkeypatch):
    from chroot_distro import dirfd

    covered = (desktop.root / "etc").stat()
    monkeypatch.setattr(dirfd, "_mount_id", lambda fd: 2 if os.path.samestat(os.fstat(fd), covered) else 1)
    setup_wsl(desktop)
    assert not wsl_conf(desktop.root).exists()


@pytest.mark.parametrize("entry", ["symlink", "hardlink", "fifo", "directory"])
def test_wsl_planted_destination_is_left_alone(desktop, tmp_path, make_hardlink, entry):
    victim = tmp_path / "host-file"
    victim.write_text("KEEP")
    dest = wsl_conf(desktop.root)
    dest.parent.mkdir()
    if entry == "symlink":
        dest.symlink_to(victim)
    elif entry == "hardlink":
        make_hardlink(victim, dest)
    elif entry == "fifo":
        os.mkfifo(dest)
    else:
        dest.mkdir()
    before = dest.lstat()
    setup_wsl(desktop)
    assert os.path.samestat(before, dest.lstat())
    assert victim.read_text() == "KEEP"


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
@pytest.mark.parametrize("temporary", ["legacy", "exclusive"])
def test_cookie_temporary_collision_does_not_touch_target(tmp_path, monkeypatch, kind, temporary, make_hardlink):
    victim = tmp_path / "victim"
    victim.write_text("KEEP")
    victim.chmod(0o644)
    dest = tmp_path / "cookie"
    if temporary == "legacy":
        planted = tmp_path / "cookie.tmp"
    else:
        random = iter([b"a" * 8, b"b" * 8])
        monkeypatch.setattr(os, "urandom", lambda count: next(random))
        planted = tmp_path / f"cookie.{os.getpid()}.{(b'a' * 8).hex()}.tmp"
    if kind == "symlink":
        planted.symlink_to(victim)
    else:
        make_hardlink(victim, planted)
    previous_umask = os.umask(0o777)
    try:
        xauthority.write_xauthority(str(dest), entries())
    finally:
        os.umask(previous_umask)

    assert victim.read_text() == "KEEP"
    assert stat.S_IMODE(victim.stat().st_mode) == 0o644
    assert planted.exists()
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    assert xauthority.read_xauthority(str(dest)) == entries()


def test_wsl_config_race_preserves_new_entry(desktop, monkeypatch):
    real_link = atomic.link_at
    dest = wsl_conf(desktop.root)

    def link(src_fd, src, dst_fd, dst):
        dest.write_text("existing configuration\n")
        real_link(src_fd, src, dst_fd, dst)

    monkeypatch.setattr(atomic, "link_at", link)
    setup_wsl(desktop)

    assert dest.read_text() == "existing configuration\n"
    assert list(dest.parent.iterdir()) == [dest]


@pytest.mark.parametrize("failure", ["write", "link", "interrupt"])
def test_failed_wsl_creation_cleans_up_and_can_retry(desktop, monkeypatch, failure):
    real_atomic = nvidia.atomic_write

    def fail(*args, **kwargs):
        if failure == "interrupt":
            raise KeyboardInterrupt
        raise OSError(errno.EIO, "fixture failure")

    with monkeypatch.context() as patch:
        if failure == "link":
            patch.setattr(atomic, "link_at", fail)
        else:
            @contextlib.contextmanager
            def write(*args, **kwargs):
                with real_atomic(*args, **kwargs) as out:
                    out.write("partial")
                    fail()
                    yield out

            patch.setattr(nvidia, "atomic_write", write)
        if failure == "interrupt":
            with pytest.raises(KeyboardInterrupt):
                setup_wsl(desktop)
        else:
            setup_wsl(desktop)

    dest = wsl_conf(desktop.root)
    assert list(dest.parent.iterdir()) == []
    setup_wsl(desktop)
    assert dest.read_text() == "/usr/lib/wsl/lib\n"


def test_wsl_integration_keeps_driver_bindings(desktop, tmp_path, monkeypatch):
    host = tmp_path / "wsl"
    host.mkdir()
    (desktop.root / "usr/lib").mkdir(parents=True)
    (desktop.root / "lib").symlink_to("usr/lib")
    monkeypatch.setattr(nvidia, "is_wsl", lambda: True)
    monkeypatch.setattr(nvidia, "find_wsl_libraries", lambda: [(str(host), "/usr/lib/wsl")])
    monkeypatch.setattr(nvidia, "find_nvidia_device_nodes", lambda: [])
    monkeypatch.setattr(nvidia, "find_nvidia_configs", lambda: [])
    monkeypatch.setattr(nvidia, "find_nvidia_binaries", lambda: [])

    binds, env = nvidia.get_nvidia_integration(str(desktop.root))

    assert binds == [(str(host), "/usr/lib/wsl")]
    assert env["GALLIUM_DRIVER"] == "d3d12"
    setup_wsl(desktop)
    assert wsl_conf(desktop.root).read_text() == "/usr/lib/wsl/lib\n"



def test_wsl_parent_replaced_after_pin_keeps_write_in_original(desktop, tmp_path, monkeypatch):
    dest = wsl_conf(desktop.root)
    outside = tmp_path / "outside"
    outside.mkdir()
    original = tmp_path / "original"
    atomic_write = nvidia.atomic_write

    @contextlib.contextmanager
    def write(*args, **kwargs):
        dest.parent.rename(original)
        dest.parent.symlink_to(outside)
        with atomic_write(*args, **kwargs) as stream:
            yield stream

    monkeypatch.setattr(nvidia, "atomic_write", write)
    setup_wsl(desktop)
    assert (original / dest.name).read_text() == "/usr/lib/wsl/lib\n"
    assert not list(outside.iterdir())


def test_wsl_fsync_failure_after_publication_leaves_complete_file(desktop, monkeypatch):
    fsync_file = os.fsync

    def fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "directory fsync failed")
        fsync_file(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    setup_wsl(desktop)
    dest = wsl_conf(desktop.root)
    assert dest.read_text() == "/usr/lib/wsl/lib\n"
    assert list(dest.parent.iterdir()) == [dest]
