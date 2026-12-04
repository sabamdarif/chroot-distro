from unittest.mock import patch

import os
import struct

import pytest

from chroot_distro.commands.login import bindings
from chroot_distro.helpers import nvidia


# ── _is_glvnd_neutral ─────────────────────────────────────────────────────────
@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/usr/lib/libGLX_nvidia.so.0", False),  # vendor lib, not neutral
    ],
)
def test_is_glvnd_neutral_vendor(path, expected):
    assert nvidia._is_glvnd_neutral(path) is expected


def test_is_glvnd_neutral_matches_known_names():
    # Drive purely off the module's own table so we don't hardcode guesses.
    for name in nvidia._GLVND_NEUTRAL_BASENAMES:
        assert nvidia._is_glvnd_neutral(f"/usr/lib/{name}") is True
        assert nvidia._is_glvnd_neutral(f"/usr/lib/{name}.1") is True


# ── _detect_guest_lib_dirs ────────────────────────────────────────────────────
@pytest.mark.parametrize(("arch", "dirs", "expected"), [
    ("x86_64", ["x86_64-linux-gnu", "i386-linux-gnu"], {
        "x86_64": "/usr/lib/x86_64-linux-gnu/", "i686": "/usr/lib/i386-linux-gnu/",
    }),
    ("aarch64", ["aarch64-linux-gnu"], {"aarch64": "/usr/lib/aarch64-linux-gnu/"}),
    ("i686", [], {"i686": "/usr/lib/"}),
])
def test_guest_abi_layout(tmp_path, arch, dirs, expected):
    for directory in dirs:
        (tmp_path / "usr/lib" / directory).mkdir(parents=True)
    fd = os.open(tmp_path, os.O_DIRECTORY)
    try:
        assert nvidia._guest_library_dirs(fd, arch) == expected
    finally:
        os.close(fd)


def elf(bits, machine):
    return b"\x7fELF" + bytes([bits, 1, 1]) + bytes(9) + struct.pack("<HH", 3, machine)


@pytest.mark.parametrize("guest_arch", ["x86_64", "i686"])
def test_native_library_selection_checks_machine_and_keeps_sonames(tmp_path, monkeypatch, guest_arch):
    host = tmp_path / "host"
    host.mkdir()
    guest = tmp_path / "guest"
    lib = guest / "usr/lib"
    (lib / "i386-linux-gnu").mkdir(parents=True)
    (lib / "x86_64-linux-gnu/vdpau").mkdir(parents=True)
    host_files = {
        "libcuda.so.123": elf(2, 62),
        "libnvoptix.so.1": elf(2, 183),
        "libnvcuvid.so": elf(1, 3),
        "libnvidia-empty.so": b"",
        "libGLX_nvidia.so.0": elf(2, 62),
    }
    files = []
    for name, header in host_files.items():
        path = host / name
        path.write_bytes(header)
        files.append(str(path))
    (host / "libcuda.so.1").symlink_to("libcuda.so.123")
    (host / "libcuda.so.0").symlink_to("missing")
    files.extend(str(host / name) for name in ("libcuda.so.1", "libcuda.so.0"))
    (lib / "x86_64-linux-gnu/libcuda.so.1").touch()
    (lib / "x86_64-linux-gnu/libGLX_nvidia.so.0").write_bytes(elf(2, 62))
    monkeypatch.setattr(nvidia, "_HOST_LIB_DIRS", (str(host) + "/",))
    monkeypatch.setattr(nvidia, "_walk_host_libraries", lambda: iter(files))
    mapped = {destination: source for source, destination in nvidia.find_nvidia_libraries(str(guest), guest_arch)}
    assert mapped["/usr/lib/i386-linux-gnu/libnvcuvid.so"] == str(host / "libnvcuvid.so")
    if guest_arch == "x86_64":
        assert mapped["/usr/lib/x86_64-linux-gnu/libcuda.so.1"] == str(host / "libcuda.so.123")
        assert mapped["/usr/lib/x86_64-linux-gnu/libcuda.so.123"] == str(host / "libcuda.so.123")
        assert len(mapped) == 3
    else:
        assert len(mapped) == 1


def test_native_detection_requires_numbered_character_device(monkeypatch):
    candidates = ["/dev/nvidia10-other", "/dev/nvidia2"]
    monkeypatch.setattr(nvidia, "is_wsl", lambda: False)
    monkeypatch.setattr(nvidia.glob, "glob", lambda pattern: candidates if pattern.startswith("/dev/nvidia") else [])
    monkeypatch.setattr(nvidia, "_is_character_device", lambda path: path in {"/dev/nvidia10-other", "/dev/nvidia8"})
    assert not nvidia.detect_nvidia_gpu()
    candidates.append("/dev/nvidia8")
    assert nvidia.detect_nvidia_gpu()
    assert nvidia.find_nvidia_device_nodes() == [("/dev/nvidia8", "/dev/nvidia8")]


def test_walk_host_libraries_covers_subdirectories_once(tmp_path, monkeypatch):
    lib = tmp_path / "lib"
    (lib / "vdpau").mkdir(parents=True)
    (lib / "libnvidia-ml.so.1").write_bytes(b"\x7fELF\x02")
    (lib / "vdpau" / "libvdpau_nvidia.so.1").write_bytes(b"\x7fELF\x02")
    (lib / "vdpau" / "cycle").symlink_to(lib)
    (lib / "libpng16.so.16").write_bytes(b"\x7fELF\x02")
    (tmp_path / "lib64").symlink_to(lib)
    monkeypatch.setattr(nvidia, "_HOST_LIB_ROOTS", (str(lib), str(tmp_path / "lib64")))

    found = sorted(nvidia._walk_host_libraries())

    # lib64 is another name for lib, so nothing under it is yielded a second
    # time, and a library no pattern names is never yielded at all.
    assert found == [
        str(lib / "libnvidia-ml.so.1"),
        str(lib / "vdpau" / "libvdpau_nvidia.so.1"),
    ]


# ── get_bindings: one host library, several guest names ───────────────────────
def test_get_bindings_keeps_every_guest_name_of_one_source():
    source = "/usr/lib/libGLX_nvidia.so.610.57.04"
    pairs = [
        (source, "/usr/lib/x86_64-linux-gnu/libGLX_nvidia.so"),
        (source, "/usr/lib/x86_64-linux-gnu/libGLX_nvidia.so.0"),
        (source, "/usr/lib/x86_64-linux-gnu/libGLX_nvidia.so.610.57.04"),
    ]
    with (
        patch("os.path.exists", return_value=True),
        patch("chroot_distro.commands.login.bindings.IS_TERMUX", False),
        patch.object(bindings.nvidia_helper, "get_nvidia_integration", return_value=(pairs, {})),
    ):
        binds, _rslave = bindings.get_bindings(rootfs="/fake/rootfs", nvidia_integration=True)

    # The soname a loader opens (libGLX_nvidia.so.0) is one of three names for
    # the same host file, so none of them may be dropped as a duplicate.
    dsts = [dst for src, dst in binds if src == source]
    assert dsts == ["/fake/rootfs" + guest for _s, guest in pairs]


# ── nvidia_env_vars (branches on is_wsl) ──────────────────────────────────────
def test_nvidia_env_vars_wsl(monkeypatch):
    monkeypatch.setattr(nvidia, "is_wsl", lambda: True)
    env = nvidia.nvidia_env_vars()
    assert env["GALLIUM_DRIVER"] == "d3d12"
    assert "__NV_PRIME_RENDER_OFFLOAD" not in env


def test_nvidia_env_vars_native(monkeypatch):
    monkeypatch.setattr(nvidia, "is_wsl", lambda: False)
    env = nvidia.nvidia_env_vars()
    assert env["__NV_PRIME_RENDER_OFFLOAD"] == "1"
    assert env["__GLX_VENDOR_LIBRARY_NAME"] == "nvidia"
    assert "GALLIUM_DRIVER" not in env


# ── is_wsl (reads /proc/version) ──────────────────────────────────────────────
def test_is_wsl_true(monkeypatch, tmp_path):
    ver = tmp_path / "version"
    ver.write_text("Linux version 5.15 microsoft-standard-WSL2")
    import builtins

    real_open = builtins.open

    def fake_open(path, *a, **k):
        if path == "/proc/version":
            return real_open(str(ver), *a, **k)
        return real_open(path, *a, **k)

    monkeypatch.setattr(builtins, "open", fake_open)
    assert nvidia.is_wsl() is True


def test_is_wsl_missing_proc(monkeypatch):
    import builtins

    def boom(path, *a, **k):
        if path == "/proc/version":
            raise OSError("nope")
        return builtins.open(path, *a, **k)

    monkeypatch.setattr(builtins, "open", boom)
    assert nvidia.is_wsl() is False


def test_wsl_nvidia_detection_requires_dxg_and_a_matching_driver(tmp_path, monkeypatch):
    lib = tmp_path / "lib"
    lib.mkdir()
    cuda = lib / "libcuda.so.1"
    cuda.write_bytes(elf(2, 183))
    monkeypatch.setattr(nvidia, "WSL_LIB_ROOT", str(tmp_path))
    monkeypatch.setattr(nvidia, "is_wsl", lambda: True)
    monkeypatch.setattr(nvidia, "get_device_cpu_arch", lambda: "x86_64")
    monkeypatch.setattr(nvidia, "_is_character_device", lambda path: path == "/dev/dxg")
    assert not nvidia.detect_nvidia_gpu()
    cuda.write_bytes(elf(2, 62))
    assert nvidia.detect_nvidia_gpu()
    monkeypatch.setattr(nvidia, "_is_character_device", lambda path: False)
    assert not nvidia.detect_nvidia_gpu()
