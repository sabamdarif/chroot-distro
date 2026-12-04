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


@pytest.fixture
def display_dirs(monkeypatch):
    settings = {}
    for name in ("WAYLAND_DISPLAY", "PULSE_SERVER", "DISPLAY", "XAUTHORITY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(display, "get_host_env_var", lambda name: settings.get(name, ""))
    monkeypatch.setattr(x11, "get_invoking_env", lambda: {})
    monkeypatch.setattr(display, "resolve_invoking_uid", os.getuid)
    with tempfile.TemporaryDirectory(prefix="cd-desktop-") as location:
        root = Path(location)
        runtime = root / "some-runtime~"
        runtime.mkdir(mode=0o700)
        settings["XDG_RUNTIME_DIR"] = str(runtime)
        yield root, runtime, settings


def listen(stack, path):
    server = stack.enter_context(socket.socket(socket.AF_UNIX))
    server.bind(str(path))
    return server


def test_runtime_survives_missing_and_recreated_sockets(display_dirs, monkeypatch):
    root, runtime, _ = display_dirs
    external = root / "system"
    monkeypatch.setattr(display, "_SYSTEM_BUS", str(external))
    (runtime / "pulse").mkdir()
    bus = runtime / "bus"
    bus.touch()
    env, sources = display.resolve_display_env()
    assert env["XDG_RUNTIME_DIR"] == str(runtime)
    assert "DBUS_SESSION_BUS_ADDRESS" not in env
    assert list(sources) == [(str(runtime), str(runtime))]
    bus.unlink()
    with ExitStack() as stack:
        for path in (bus, runtime / "pipewire-0", runtime / "pulse/native", external, runtime / "wayland-0"):
            listen(stack, path)
        env, sources = display.resolve_display_env()
        assert "%7E/bus" in env["DBUS_SESSION_BUS_ADDRESS"]
        assert env["WAYLAND_DISPLAY"] == "wayland-0"
        assert env["PULSE_SERVER"] == f"unix:{runtime}/pulse/native"
        assert list(sources) == [(str(runtime), str(runtime)), (str(external), str(external))]
        first = bus.stat()
        bus.unlink()
        listen(stack, bus)
        assert not os.path.samestat(first, bus.stat())
        assert list(display.resolve_display_env()[1]) == list(sources)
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
        env, sources = display.resolve_display_env()
        assert env["PULSE_SERVER"] == os.environ["PULSE_SERVER"]
        assert env["DBUS_SESSION_BUS_ADDRESS"] == settings["DBUS_SESSION_BUS_ADDRESS"]
        assert env["PIPEWIRE_RUNTIME_DIR"] == str(root)
        assert env["PIPEWIRE_REMOTE"] == "pipewire"
        assert set(sources) >= {
            (str(runtime), str(runtime)), (str(wayland), str(alias)), (str(pulse), str(pulse)),
            (str(pipewire), str(pipewire)), (str(bus_one), str(bus_one)), (str(bus_two), str(bus_two)),
        }
        monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
        env, sources = display.resolve_display_env()
        assert env["WAYLAND_DISPLAY"] == str(wayland)
        assert (str(wayland), str(wayland)) in sources
        assert all(not dest.startswith(str(runtime) + "/") for _, dest in sources)
        env, sources = display.resolve_display_env({"WAYLAND_DISPLAY", "PULSE_SERVER", "PIPEWIRE_REMOTE"})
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
        env, sources = display.resolve_display_env()
    assert "XDG_RUNTIME_DIR" not in env
    assert all(not stat.S_ISDIR(info.st_mode) for info in sources.values())


def test_get_bindings_respects_destination_and_recurses_for_runtime(display_dirs, monkeypatch):
    root, runtime, _ = display_dirs
    monkeypatch.setattr(bindings, "IS_TERMUX", False)
    info = runtime.stat()
    optional = set()
    binds, recursive = bindings.get_bindings(
        str(root / "guest"), shared_display=True,
        display_binds={(str(runtime), "/run/desktop"): info}, optional_sources=optional,
    )
    assert (str(runtime), str(root / "guest/run/desktop")) in binds
    assert str(root / "guest/run/desktop") in recursive
    assert str(runtime) in optional


def test_socket_replaced_after_planning_skips_mount(display_dirs, monkeypatch):
    root, runtime, _ = display_dirs
    path = root / "real"
    alias = root / "alias"
    alias.symlink_to(path)
    fake_mount = Mock()
    monkeypatch.setattr(isolation.holder_state, "refuse_shared_authority", Mock())
    monkeypatch.setattr(isolation.mount_manager, "safe_mount", fake_mount)
    with ExitStack() as stack:
        listen(stack, path)
        settings = {str(path): path.stat()}
        path.unlink()
        listen(stack, path)
        kwargs = dict(best_effort_sources=frozenset({str(path)}), source_stats=settings)
        assert isolation.apply_bind_mounts(str(runtime), [(str(path), str(alias))], **kwargs) == []
        fake_mount.assert_not_called()

        def mounted(fd, target, **opts):
            assert os.path.samestat(os.fstat(fd), path.stat())
            assert target == str(alias)

        fake_mount.side_effect = mounted
        settings[str(path)] = path.stat()
        assert isolation.apply_bind_mounts(str(runtime), [(str(path), str(alias))], **kwargs) == [str(alias)]
        fd = fake_mount.call_args.args[0]
        with pytest.raises(OSError) as closed:
            os.fstat(fd)
        assert closed.value.errno == errno.EBADF
