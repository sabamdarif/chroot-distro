from chroot_distro.helpers import sound


def test_pulse_fallback_requires_socket(monkeypatch):
    monkeypatch.setattr(sound, "get_host_env_var", lambda name: "")
    monkeypatch.setattr(sound, "socket_exists", lambda path: path == "/custom/pulse/native")
    assert sound.resolve_sound_env("/missing") == {}
    assert sound.resolve_sound_env("/custom") == {"PULSE_SERVER": "unix:/custom/pulse/native"}


def test_explicit_pulse_server_forwarded(monkeypatch):
    monkeypatch.setattr(sound, "get_host_env_var", lambda name: "unix:/some/other/path")
    assert sound.resolve_sound_env("") == {"PULSE_SERVER": "unix:/some/other/path"}
