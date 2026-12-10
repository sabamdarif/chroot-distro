from chroot_distro.helpers import wayland


def test_wayland_session_metadata_forwarded(monkeypatch):
    values = {"WAYLAND_DISPLAY": "wayland-custom", "XDG_SESSION_TYPE": "wayland", "DESKTOP_SESSION": "gnome"}
    monkeypatch.setattr(wayland, "get_host_env_var", lambda name: values.get(name, ""))
    assert wayland.resolve_wayland_env() == values
