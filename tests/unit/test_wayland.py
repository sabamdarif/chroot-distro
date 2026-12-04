from chroot_distro.helpers import wayland


def test_wayland_fallback_requires_socket(monkeypatch):
    monkeypatch.setattr(wayland, "get_host_env_var", lambda name: "")
    monkeypatch.setattr(wayland, "socket_exists", lambda path: path == "/desktop/runtime/wayland-0")
    assert wayland.resolve_wayland_env("/missing") == {}
    assert wayland.resolve_wayland_env("/desktop/runtime") == {"WAYLAND_DISPLAY": "wayland-0"}


def test_wayland_session_metadata_forwarded(monkeypatch):
    values = {"WAYLAND_DISPLAY": "wayland-custom", "XDG_SESSION_TYPE": "wayland", "DESKTOP_SESSION": "gnome"}
    monkeypatch.setattr(wayland, "get_host_env_var", lambda name: values.get(name, ""))
    assert wayland.resolve_wayland_env("") == values
