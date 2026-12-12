"""Desktop environment discovery and descriptor-backed mount selection."""

import errno
import os
import socket
import stat
import tempfile
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock

import pytest

from chroot_distro.commands.login import bindings
from chroot_distro.helpers import display, isolation, x11
from chroot_distro.helpers.display_socket import find_display_socket


@pytest.fixture
def display_dirs(monkeypatch):
    settings = {}
    for name in ("WAYLAND_DISPLAY", "PULSE_SERVER", "DISPLAY", "XAUTHORITY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(display, "get_host_env_var", lambda name: settings.get(name, ""))
    monkeypatch.setattr(x11, "get_invoking_env", lambda: {})
    monkeypatch.setattr(display, "resolve_invoking_uid", os.getuid)
    source_info = display._source_info
    monkeypatch.setattr(display, "_source_info", lambda path: None if path == "/tmp/.X11-unix" else source_info(path))
    with tempfile.TemporaryDirectory(prefix="cd-desktop-") as location:
        root = Path(location)
        runtime = root / "some-runtime~"
        runtime.mkdir(mode=0o700)
        settings["XDG_RUNTIME_DIR"] = str(runtime)
        yield root, runtime, settings


def listen(stack, path):
    server = stack.enter_context(socket.socket(socket.AF_UNIX))
    server.bind(str(path))
    server.listen()
    return server


def test_runtime_survives_missing_and_recreated_sockets(display_dirs, monkeypatch):
    root, runtime, _ = display_dirs
    external = root / "system"
    monkeypatch.setattr(display, "_SYSTEM_BUS", str(external))
    (runtime / "pulse").mkdir()
    bus = runtime / "bus"
    bus.touch()
    setup = display.resolve_display_env()
    env, sources = setup.env, setup.binds
    assert env["XDG_RUNTIME_DIR"] == str(runtime)
    assert "DBUS_SESSION_BUS_ADDRESS" not in env
    assert list(sources) == [(str(runtime), str(runtime))]
    bus.unlink()
    with ExitStack() as stack:
        for path in (bus, runtime / "pipewire-0", runtime / "pulse/native", external, runtime / "wayland-0"):
            listen(stack, path)
        setup = display.resolve_display_env()
        env, sources = setup.env, setup.binds
        assert "%7E/bus" in env["DBUS_SESSION_BUS_ADDRESS"]
        assert env["WAYLAND_DISPLAY"] == "wayland-0"
        assert env["PULSE_SERVER"] == f"unix:{runtime}/pulse/native"
        assert list(sources) == [(str(runtime), str(runtime)), (str(external), str(external))]
        first = bus.stat()
        bus.unlink()
        listen(stack, bus)
        assert not os.path.samestat(first, bus.stat())
        assert list(display.resolve_display_env().binds) == list(sources)
    assert stat.S_ISSOCK(bus.stat().st_mode)


def test_external_wayland_pulse_pipewire_and_dbus(display_dirs, monkeypatch):
    root, runtime, settings = display_dirs
    wayland, pulse, pipewire = (root / name for name in ("wayland", "pulse", "pipewire"))
    bus_one, bus_two = root / "bus;one", root / "bus,two"
    alias = root / "wayland-alias"
    alias.symlink_to(wayland)
    in_runtime = runtime / "wayland-0"
    in_runtime.symlink_to(wayland)
    settings.update(
        DBUS_SESSION_BUS_ADDRESS=f"unix:abstract=dbus;unix:guid=abc,path={root}/bus%3Bone;unix:path={root}/bus%2Ctwo",
        PIPEWIRE_RUNTIME_DIR=str(root),
        PIPEWIRE_REMOTE="pipewire",
    )
    monkeypatch.setenv("PULSE_SERVER", f"tcp:localhost {{machine}}unix:{pulse}")
    monkeypatch.setenv("WAYLAND_DISPLAY", str(alias))
    with ExitStack() as stack:
        for path in (wayland, pulse, pipewire, bus_one, bus_two):
            listen(stack, path)
        setup = display.resolve_display_env()
        env, sources = setup.env, setup.binds
        assert env["PULSE_SERVER"] == os.environ["PULSE_SERVER"]
        assert env["DBUS_SESSION_BUS_ADDRESS"] == settings["DBUS_SESSION_BUS_ADDRESS"]
        assert env["PIPEWIRE_RUNTIME_DIR"] == str(root)
        assert env["PIPEWIRE_REMOTE"] == "pipewire"
        assert set(sources) >= {
            (str(runtime), str(runtime)), (str(wayland), str(alias)), (str(pulse), str(pulse)),
            (str(pipewire), str(pipewire)), (str(bus_one), str(bus_one)), (str(bus_two), str(bus_two)),
        }
        monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
        setup = display.resolve_display_env()
        env, sources = setup.env, setup.binds
        assert env["WAYLAND_DISPLAY"] == str(wayland)
        assert (str(wayland), str(wayland)) in sources
        assert all(not dest.startswith(str(runtime) + "/") for _, dest in sources)
        setup = display.resolve_display_env({"WAYLAND_DISPLAY", "PULSE_SERVER", "PIPEWIRE_REMOTE"})
        env, sources = setup.env, setup.binds
        assert {"WAYLAND_DISPLAY", "PULSE_SERVER", "PIPEWIRE_REMOTE"}.isdisjoint(env)
        assert all(src not in {str(wayland), str(pulse), str(pipewire)} for src, _ in sources)


def test_dbus_paths_preserve_transports_and_decode_filesystem_bytes():
    seen = []
    address = "tcp:foo=unix:path=/bad;unix:abstract=/ignored;unix:path=/bad%q1;unix:path=/bad%00;unix:guid=a,path=/a%ff"
    assert display._map_dbus_paths(address, lambda path: seen.append(os.fsencode(path)) or path) == address
    assert seen == [b"/a\xff"]


@pytest.mark.parametrize("invalid", ["relative", "/", "/run", "public"])
def test_runtime_rejects_unusable_directories(display_dirs, invalid):
    _, runtime, settings = display_dirs
    runtime.chmod(0o755)
    settings["XDG_RUNTIME_DIR"] = str(runtime) if invalid == "public" else invalid
    expected = f"/run/user/{os.getuid()}"
    info = display._source_info

    def source_info(path):
        return None if path == expected else info(path)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(display, "_source_info", source_info)
        setup = display.resolve_display_env()
        env, sources = setup.env, setup.binds
    assert "XDG_RUNTIME_DIR" not in env
    assert all(not stat.S_ISDIR(info.st_mode) for info in sources.values())


def test_get_bindings_respects_destination_and_recurses_for_runtime(display_dirs, monkeypatch):
    root, runtime, _ = display_dirs
    monkeypatch.setattr(bindings, "IS_TERMUX", False)
    info = runtime.stat()
    x_sockets = root / ".X11-unix"
    x_sockets.mkdir()
    optional = set()
    binds, recursive = bindings.get_bindings(
        str(root / "guest"), shared_display=True,
        display_binds={(str(runtime), "/run/desktop"): info, (str(x_sockets), "/tmp/.X11-unix"): x_sockets.stat()},
        optional_sources=optional,
    )
    assert (str(runtime), str(root / "guest/run/desktop")) in binds
    assert str(root / "guest/run/desktop") in recursive
    assert str(runtime) in optional
    assert (str(x_sockets), str(root / "guest/tmp/.X11-unix")) in binds
    assert str(root / "guest/tmp/.X11-unix") not in recursive


@pytest.mark.parametrize("namespaced", [False, True])
def test_desktop_bind_validates_source_in_mount_namespace(display_dirs, monkeypatch, namespaced):
    root, runtime, _ = display_dirs
    path = (root / "real").resolve()
    target = runtime / "target"
    in_holder = False

    def call(mount, *, prepare):
        nonlocal in_holder
        in_holder = True
        fd = prepare()
        try:
            return mount(rootfs_fd=fd)
        except isolation.MountError:
            return None
        finally:
            os.close(fd)
            in_holder = False

    open_source = isolation.mount_targets.open_bind_source

    def open_in_mount_namespace(path):
        assert in_holder == namespaced
        return open_source(path)

    def mounted(source, rootfs, parts, **opts):
        assert in_holder == namespaced
        assert os.path.samestat(os.fstat(int(source.rsplit("/", 1)[-1])), path.stat())
        assert rootfs == str(runtime)
        assert parts == [target.name]

    holder = Mock(call=call) if namespaced else None
    fake_mount = Mock(side_effect=mounted)
    monkeypatch.setattr(isolation.holder_state, "refuse_shared_authority", Mock())
    monkeypatch.setattr(isolation.mount_manager, "is_mounted", Mock(return_value=False))
    monkeypatch.setattr(isolation.mount_targets, "open_bind_source", open_in_mount_namespace)
    monkeypatch.setattr(isolation.mount_targets, "bind_mount_fd", fake_mount)
    with ExitStack() as stack:
        listen(stack, path)
        settings = {str(path): path.stat()}
        path.unlink()
        listen(stack, path)
        binds = [(str(path), str(target))]
        kwargs = dict(holder=holder, best_effort_sources=frozenset({str(path)}), source_stats=settings)
        assert isolation.apply_bind_mounts(str(runtime), binds, **kwargs) == []
        fake_mount.assert_not_called()

        settings[str(path)] = path.stat()
        assert isolation.apply_bind_mounts(str(runtime), binds, **kwargs) == [str(target)]
        fd = int(fake_mount.call_args.args[0].rsplit("/", 1)[-1])
        with pytest.raises(OSError) as closed:
            os.fstat(fd)
        assert closed.value.errno == errno.EBADF


def test_numbered_socket_skips_replaced_listener_and_orders_numerically(display_dirs):
    _, runtime, _ = display_dirs
    default = runtime / "X0"
    with ExitStack() as stack:
        listen(stack, default)
        default.unlink()
        stale = stack.enter_context(socket.socket(socket.AF_UNIX))
        stale.bind(str(default))
        (runtime / "X1").touch()
        (runtime / "X2").symlink_to(runtime / "X10")
        listen(stack, runtime / "X10")
        listen(stack, runtime / "X9")
        result = find_display_socket(str(runtime), "X", (os.getuid(),))
        assert result is not None
        assert result[0] == "X9"
        assert find_display_socket(str(runtime), "X", (os.getuid() + 1,)) is None
        default.unlink()
        listen(stack, default)
        result = find_display_socket(str(runtime), "X", (os.getuid(),))
        assert result is not None and result[0] == "X0"


@pytest.mark.parametrize("shared_tmp", [False, True])
def test_termux_discovers_x11_and_wayland_without_sharing_private_tmp(
    display_dirs, monkeypatch, shared_tmp,
):
    root, runtime, settings = display_dirs
    prefix = root / "usr"
    tmp = prefix / "tmp"
    x_sockets = tmp / ".X11-unix"
    x_sockets.mkdir(parents=True)
    monkeypatch.setattr(display, "termux_home_owner_ids", lambda: (os.getuid(), os.getgid()))
    settings["XDG_RUNTIME_DIR"] = str(tmp)
    with ExitStack() as stack:
        listen(stack, x_sockets / "X1")
        listen(stack, tmp / "wayland-4")
        listen(stack, tmp / "custom")
        setup = display.resolve_display_env(termux_prefix=str(prefix), shared_tmp=shared_tmp)
        target = "/tmp/wayland-4" if shared_tmp else "/run/chroot-distro/wayland"
        assert setup.env == {"DISPLAY": ":1", "WAYLAND_DISPLAY": target}
        assert set(setup.binds) == {(str(x_sockets), "/tmp/.X11-unix"), (str(tmp / "wayland-4"), target)}
        settings["WAYLAND_DISPLAY"] = "custom"
        setup = display.resolve_display_env({"DISPLAY"}, termux_prefix=str(prefix), shared_tmp=shared_tmp)
        target = "/tmp/custom" if shared_tmp else target
        assert setup.env == {"WAYLAND_DISPLAY": target}
        assert list(setup.binds) == [(str(tmp / "custom"), target)]
        assert str(runtime) not in {source for source, _ in setup.binds}


def test_explicit_host_values_bypass_display_probing(display_dirs, monkeypatch):
    _, _, settings = display_dirs
    settings["DISPLAY"] = "localhost:11.0"
    monkeypatch.setenv("WAYLAND_DISPLAY", "custom-wayland")
    probe = Mock(side_effect=AssertionError("explicit display was probed"))
    monkeypatch.setattr(display, "find_display_socket", probe)
    setup = display.resolve_display_env()
    assert setup.env["DISPLAY"] == "localhost:11.0"
    assert setup.env["WAYLAND_DISPLAY"] == "custom-wayland"
    assert setup.endpoints == {}
    assert not {"DISPLAY", "WAYLAND_DISPLAY"} & display.resolve_display_env({"DISPLAY", "WAYLAND_DISPLAY"}).env.keys()


@pytest.mark.parametrize("namespaced", [False, True])
def test_guest_display_verification_follows_guest_symlinks_and_rejects_stale_socket(display_dirs, namespaced):
    root, _, _ = display_dirs
    guest = root / "guest"
    sockets = guest / "sockets"
    sockets.mkdir(parents=True)
    (guest / "tmp").symlink_to("/sockets")
    path = sockets / "X1"

    def call(check, *, prepare):
        fd = prepare()
        try:
            return check(rootfs_fd=fd)
        finally:
            os.close(fd)

    holder = Mock(call=call) if namespaced else None
    with ExitStack() as stack:
        listen(stack, path)
        endpoints = {"DISPLAY": ("/tmp/X1", path.stat())}
        assert display.visible_display_endpoints(str(guest), holder, endpoints) == {"DISPLAY"}
        path.unlink()
        listen(stack, path)
        assert display.visible_display_endpoints(str(guest), holder, endpoints) == set()
