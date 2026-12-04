from chroot_distro.helpers import display


def test_explicit_dbus_session_and_system_addresses(monkeypatch):
    addresses = {
        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/dbus-custom",
        "DBUS_SYSTEM_BUS_ADDRESS": "unix:abstract=system",
    }
    monkeypatch.setattr(display, "get_host_env_var", lambda name: addresses.get(name, ""))
    assert display._resolve_dbus_env("") == addresses
