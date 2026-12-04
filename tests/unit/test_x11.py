import os
import socket
from types import SimpleNamespace

import pytest

from chroot_distro.helpers import x11, xauthority


def entry(number=b"1", address=b"", data=b"fixture", family=xauthority.FAMILY_LOCAL):
    return xauthority.XauthEntry(family, address, number, b"MIT-MAGIC-COOKIE-1", data)


@pytest.fixture
def credentials(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    path = home / ".Xauthority"
    monkeypatch.setattr(x11, "_invoking_home", lambda uid: str(home))
    monkeypatch.setattr(x11, "get_invoking_env", lambda: {})
    monkeypatch.delenv("XAUTHLOCALHOSTNAME", raising=False)
    return path


def test_resolve_invoking_uid(monkeypatch):
    monkeypatch.setenv("SUDO_UID", "1310")
    assert x11.resolve_invoking_uid() == 1310
    monkeypatch.setenv(x11.INVOKING_UID_ENV, "1850")
    assert x11.resolve_invoking_uid() == 1850


def test_sudo_recovers_display_and_explicit_xauthority(credentials, monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("XAUTHORITY", raising=False)
    monkeypatch.setattr(x11, "get_invoking_env", lambda: {"DISPLAY": ":7", "XAUTHORITY": str(credentials)})
    assert x11.resolve_host_x11_env("") == {"DISPLAY": ":7", "XAUTHORITY": str(credentials)}
    assert x11.resolve_host_x11_env("", include_auth=False) == {"DISPLAY": ":7"}


def test_fallback_display_requires_socket(monkeypatch):
    monkeypatch.setattr(x11, "get_host_env_var", lambda var: "")
    monkeypatch.setattr(x11, "socket_exists", lambda path: path == "/x11/X0")
    assert x11.resolve_host_display("/missing") == ""
    assert x11.resolve_host_display("/x11") == ":0"


def test_selected_cookie_matches_display_and_host(credentials):
    xauthority.write_xauthority(str(credentials), [
        entry(number=b"2", family=xauthority.FAMILY_WILD),
        entry(number=b"", data=b"any", family=xauthority.FAMILY_WILD),
        entry(address=b"another-host"),
        entry(address=os.fsencode(socket.gethostname()), data=b"exact"),
    ])
    entries = x11.read_display_cookie(str(credentials), "", "unix:1.2")
    assert [(item.family, item.address, item.number, item.data) for item in entries] == [
        (xauthority.FAMILY_WILD, b"", b"1", b"exact"),
        (xauthority.FAMILY_WILD, b"", b"1", b"any"),
    ]
    assert not x11.read_display_cookie(str(credentials), "", "broken")
    assert not x11.read_display_cookie(str(credentials), "", "remote:1")


def test_xwayland_discovery_uses_matching_display(tmp_path, credentials, monkeypatch):
    runtime = tmp_path / "run"
    runtime.mkdir(mode=0o700)
    older = runtime / ".mutter-Xwaylandauth.older"
    newer = runtime / ".mutter-Xwaylandauth.newer"
    xauthority.write_xauthority(str(older), [entry(b"1")])
    xauthority.write_xauthority(str(newer), [entry(b"2")])
    os.utime(older, (2, 2))
    os.utime(newer, (5, 5))
    monkeypatch.setattr(x11, "get_host_env_var", lambda var: ":1.0" if var == "DISPLAY" else "")
    assert x11.resolve_host_x11_env(str(runtime))["XAUTHORITY"] == str(older)


@pytest.mark.parametrize("kind", ["external", "fifo", "directory", "loop"])
def test_unauthorized_or_nonregular_source_is_ignored(credentials, tmp_path, kind):
    if kind == "external":
        outside = tmp_path / "outside"
        xauthority.write_xauthority(str(outside), [entry()])
        credentials.symlink_to(outside)
    elif kind == "fifo":
        os.mkfifo(credentials)
    elif kind == "directory":
        credentials.mkdir()
    else:
        credentials.symlink_to(credentials.name)
    assert x11.read_display_cookie(str(credentials), "", ":1") == []


def test_source_replacement_is_not_followed(credentials, tmp_path, monkeypatch):
    xauthority.write_xauthority(str(credentials), [entry()])
    outside = tmp_path / "outside"
    xauthority.write_xauthority(str(outside), [entry()])
    source_check = x11._is_safe_auth_path

    def check(*args):
        allowed = source_check(*args)
        credentials.unlink()
        credentials.symlink_to(outside)
        return allowed

    monkeypatch.setattr(x11, "_is_safe_auth_path", check)
    assert not x11.read_display_cookie(str(credentials), "", ":1")


def test_opened_cookie_is_read_before_source_replacement(credentials, monkeypatch):
    xauthority.write_xauthority(str(credentials), [entry()])
    read = x11.read_xauthority

    def replace(fd):
        credentials.unlink()
        xauthority.write_xauthority(str(credentials), [entry(data=b"replacement")])
        return read(fd)

    monkeypatch.setattr(x11, "read_xauthority", replace)
    assert x11.read_display_cookie(str(credentials), "", ":1")[0].data == b"fixture"


@pytest.fixture
def dev_tmpfs(tmp_path, monkeypatch):
    root = tmp_path / "guest"
    dev = root / "dev"
    dev.mkdir(parents=True)
    monkeypatch.setattr(x11.mount_manager, "_mount_fs_and_options", lambda path: ("tmpfs", ""))
    fstat = x11.os.fstat
    owners = []

    def stat_fd(fd):
        info = fstat(fd)
        if info.st_ino != dev.stat().st_ino:
            return info
        return SimpleNamespace(st_dev=-19, st_ino=info.st_ino, st_mode=info.st_mode)

    monkeypatch.setattr(x11.os, "fstat", stat_fd)
    monkeypatch.setattr(x11.os, "fchown", lambda fd, uid, gid: owners.append((fstat(fd).st_ino, uid, gid)))
    return root, owners


@pytest.mark.parametrize("namespaced", [False, True])
def test_overlapping_sessions_keep_separate_cookies(dev_tmpfs, namespaced):
    root, owners = dev_tmpfs

    def in_holder(callback, *, prepare):
        fd = prepare()
        try:
            return callback(fd)
        finally:
            os.close(fd)

    holder = SimpleNamespace(call=in_holder) if namespaced else None
    one = x11.provision_guest_xauthority(str(root), holder, entries=[entry(data=b"one")], guest_uid=123, guest_gid=314)
    two = x11.provision_guest_xauthority(str(root), holder, entries=[entry(data=b"two")], guest_uid=456, guest_gid=271)
    assert one and two and one != two
    for path, data, ids in ((one, b"one", (123, 314)), (two, b"two", (456, 271))):
        dest = root / path.lstrip("/")
        assert dest.stat().st_mode & 0o777 == 0o600
        assert (dest.stat().st_ino, *ids) in owners
        assert xauthority.read_xauthority(str(dest))[0].data == data


@pytest.mark.parametrize("symlink", [False, True])
def test_cookie_requires_private_dev_mount(tmp_path, symlink):
    root = tmp_path / "guest"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    if symlink:
        (root / "dev").symlink_to(outside)
    else:
        (root / "dev").mkdir()
    assert x11.provision_guest_xauthority(str(root), None, entries=[entry()], guest_uid=1, guest_gid=1) is None
    assert not list(outside.iterdir())
    if not symlink:
        assert not list((root / "dev").iterdir())


def test_host_settings_recovered_from_invoking_environment(monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("XAUTHORITY", raising=False)
    monkeypatch.setattr(x11, "get_invoking_env", lambda: {"DISPLAY": ":24", "XAUTHORITY": "/desktop/auth"})
    assert x11.resolve_host_x11_env("") == {"DISPLAY": ":24", "XAUTHORITY": "/desktop/auth"}
