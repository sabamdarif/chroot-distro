import os
import struct

import pytest
from unittest.mock import patch

from chroot_distro.helpers import binfmt

# Straight from qemu's own scripts/qemu-binfmt-conf.sh, so a drift in the
# generated signature shows up as a diff against the reference, not a guess.
QEMU_AARCH64_MAGIC = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00"
QEMU_AARCH64_MASK = b"\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff"


@pytest.fixture(autouse=True)
def dispatcher(tmp_path):
    (tmp_path / "status").write_text("enabled\n")


def _write_entry(directory, name, *, interpreter, magic, mask, enabled=True, offset=0, flags="PF"):
    head = "enabled\n" if enabled else "disabled\n"
    body = f"interpreter {interpreter}\nflags: {flags}\noffset {offset}\nmagic {magic.hex()}\nmask {mask.hex()}\n"
    (directory / name).write_text(head + body)


def test_elf_signature_matches_qemus_own_table():
    assert binfmt._elf_signature("aarch64") == (QEMU_AARCH64_MAGIC, QEMU_AARCH64_MASK)
    assert binfmt._elf_signature("mips") is None


def test_registered_interpreter_matches_by_magic_not_by_name(tmp_path):
    _write_entry(
        tmp_path,
        "some-vendor-name",
        interpreter="/usr/bin/qemu-aarch64-static",
        magic=QEMU_AARCH64_MAGIC,
        mask=QEMU_AARCH64_MASK,
    )
    with patch.object(binfmt, "BINFMT_DIR", str(tmp_path)):
        assert binfmt.registered_interpreter("aarch64") == "/usr/bin/qemu-aarch64-static"
        assert binfmt.registered_interpreter("riscv64") is None


def test_registered_interpreter_ignores_entries_it_cannot_judge(tmp_path):
    _write_entry(
        tmp_path,
        "qemu-aarch64",
        interpreter="/usr/bin/qemu-aarch64-static",
        magic=QEMU_AARCH64_MAGIC,
        mask=QEMU_AARCH64_MASK,
        enabled=False,
    )
    (tmp_path / "python3.12").write_text("enabled\ninterpreter /usr/bin/python3.12\nflags: \nextension .py\n")
    with patch.object(binfmt, "BINFMT_DIR", str(tmp_path)):
        assert binfmt.registered_interpreter("aarch64") is None


def test_ensure_handler_registers_with_the_fix_binary_flag(tmp_path):
    register = tmp_path / "register"
    register.write_text("")
    original = binfmt._coverage

    def kernel_register(arch):
        if register.read_text():
            _write_entry(tmp_path, "cd-static-aarch64", interpreter="/usr/bin/qemu-aarch64-static",
                         magic=QEMU_AARCH64_MAGIC, mask=QEMU_AARCH64_MASK, flags="F")
        return original(arch)

    with (
        patch.object(binfmt, "BINFMT_DIR", str(tmp_path)),
        patch.object(binfmt, "_REGISTER", str(register)),
        patch.object(binfmt, "find_emulator", return_value="/usr/bin/qemu-aarch64-static"),
        patch.object(binfmt, "_coverage", side_effect=kernel_register),
    ):
        interpreter, reason = binfmt.ensure_handler("aarch64")

    assert (interpreter, reason) == ("/usr/bin/qemu-aarch64-static", "")
    fields = register.read_text().strip("\n").split(":")
    assert fields[1] == "cd-static-aarch64"
    assert fields[2] == "M"
    assert fields[6] == "/usr/bin/qemu-aarch64-static"
    # F is what survives the chroot; C would make setuid a host-wide escalation.
    assert fields[7] == "F"
    assert fields[4] == "".join(f"\\x{b:02x}" for b in QEMU_AARCH64_MAGIC)


def test_ensure_handler_leaves_an_existing_entry_alone(tmp_path):
    register = tmp_path / "register"
    register.write_text("")
    _write_entry(
        tmp_path,
        "qemu-aarch64",
        interpreter="/opt/qemu-aarch64",
        magic=QEMU_AARCH64_MAGIC,
        mask=QEMU_AARCH64_MASK,
    )
    with (
        patch.object(binfmt, "BINFMT_DIR", str(tmp_path)),
        patch.object(binfmt, "_REGISTER", str(register)),
    ):
        assert binfmt.ensure_handler("aarch64") == ("/opt/qemu-aarch64", "")
    assert register.read_text() == ""


def test_ensure_handler_reports_why_it_could_not_register(tmp_path):
    register = tmp_path / "register"
    register.write_text("")
    with (
        patch.object(binfmt, "BINFMT_DIR", str(tmp_path)),
        patch.object(binfmt, "_REGISTER", str(register)),
        patch.object(binfmt, "find_emulator", return_value=None),
    ):
        interpreter, reason = binfmt.ensure_handler("aarch64")
    assert interpreter is None
    assert "emulator" in reason

    with (
        patch.object(binfmt, "BINFMT_DIR", str(tmp_path)),
        patch.object(binfmt, "_REGISTER", str(tmp_path / "absent")),
    ):
        interpreter, reason = binfmt.ensure_handler("aarch64")
    assert interpreter is None
    assert "CONFIG_BINFMT_MISC" in reason


def test_ensure_handler_honours_cd_no_binfmt(tmp_path, monkeypatch):
    monkeypatch.setenv("CD_NO_BINFMT", "1")
    with patch.object(binfmt, "BINFMT_DIR", str(tmp_path)):
        interpreter, reason = binfmt.ensure_handler("aarch64")
    assert interpreter is None
    assert "CD_NO_BINFMT" in reason


def test_cd_no_binfmt_still_reports_an_entry_someone_else_registered(tmp_path, monkeypatch):
    monkeypatch.setenv("CD_NO_BINFMT", "1")
    _write_entry(
        tmp_path,
        "qemu-aarch64",
        interpreter="/usr/bin/qemu-aarch64-static",
        magic=QEMU_AARCH64_MAGIC,
        mask=QEMU_AARCH64_MASK,
    )
    with patch.object(binfmt, "BINFMT_DIR", str(tmp_path)):
        assert binfmt.ensure_handler("aarch64") == ("/usr/bin/qemu-aarch64-static", "")


def test_find_emulator_prefers_a_static_build(tmp_path):
    for name in ("qemu-aarch64", "qemu-aarch64-static"):
        path = tmp_path / name
        data = bytearray(120)
        data[:20] = binfmt._elf_signature("x86_64")[0]
        struct.pack_into("<Q", data, 32, 64)
        struct.pack_into("<HH", data, 54, 56, 1)
        struct.pack_into("<I", data, 64, 1 if name.endswith("-static") else 3)
        path.write_bytes(data)
        os.chmod(path, 0o755)
    with patch.object(binfmt, "_SEARCH_DIRS", (str(tmp_path),)), patch.object(binfmt, "needs_emulation", return_value=False):
        assert binfmt.find_emulator("aarch64") == f"{tmp_path}/qemu-aarch64-static"
        (tmp_path / "qemu-aarch64-static").unlink()
        assert binfmt.find_emulator("aarch64") is None
        assert binfmt.find_emulator("riscv64") is None


def test_covered_arches_lists_what_can_run(tmp_path):
    _write_entry(
        tmp_path,
        "qemu-aarch64",
        interpreter="/usr/bin/qemu-aarch64-static",
        magic=QEMU_AARCH64_MAGIC,
        mask=QEMU_AARCH64_MASK,
    )
    with patch.object(binfmt, "BINFMT_DIR", str(tmp_path)):
        assert binfmt.covered_arches() == ["aarch64"]

@pytest.mark.parametrize("state", ["disabled", None])
def test_dispatcher_required_despite_enabled_entry(tmp_path, monkeypatch, state):
    monkeypatch.setattr(binfmt, "BINFMT_DIR", str(tmp_path))
    status = tmp_path / "status"
    if state:
        status.write_text(state)
    else:
        status.unlink()
    _write_entry(tmp_path, "qemu", interpreter="/qemu", magic=QEMU_AARCH64_MAGIC, mask=QEMU_AARCH64_MASK)
    assert binfmt.ensure_handler("aarch64")[0] is None
    assert binfmt.covered_arches() == []


def test_unreadable_dispatcher_status_is_reported(tmp_path, monkeypatch):
    from builtins import open as real_open

    monkeypatch.setattr(binfmt, "BINFMT_DIR", str(tmp_path))
    _write_entry(tmp_path, "qemu", interpreter="/pinned/qemu", magic=QEMU_AARCH64_MAGIC, mask=QEMU_AARCH64_MASK)

    def open_status(path, *args, **kwargs):
        if path == str(tmp_path / "status"):
            raise PermissionError("denied")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", open_status)
    interpreter, reason = binfmt.ensure_handler("aarch64")
    assert interpreter is None
    assert "cannot read binfmt_misc status" in reason


@pytest.mark.parametrize("flags", ["P", "LF", ""])
def test_incompatible_overlapping_entry(tmp_path, monkeypatch, flags):
    monkeypatch.setattr(binfmt, "BINFMT_DIR", str(tmp_path))
    for name, entry_flags in (("fixed", "F"), ("other", flags)):
        _write_entry(tmp_path, name, interpreter="/qemu", magic=QEMU_AARCH64_MAGIC, mask=QEMU_AARCH64_MASK, flags=entry_flags)
    assert binfmt.ensure_handler("aarch64")[0] is None


def test_legacy_project_registration_is_superseded(tmp_path, monkeypatch):
    monkeypatch.setattr(binfmt, "BINFMT_DIR", str(tmp_path))
    _write_entry(tmp_path, "cd-qemu-aarch64", interpreter="/old", magic=QEMU_AARCH64_MAGIC, mask=QEMU_AARCH64_MASK)
    assert binfmt.registered_interpreter("aarch64") is None
    _write_entry(tmp_path, "cd-static-aarch64", interpreter="/new", magic=QEMU_AARCH64_MAGIC, mask=QEMU_AARCH64_MASK, flags="F")
    assert binfmt.registered_interpreter("aarch64") == "/new"


def test_registration_collision_rechecks_kernel_state(tmp_path, monkeypatch):
    from builtins import open as real_open

    register = tmp_path / "register"
    register.touch()
    monkeypatch.setattr(binfmt, "BINFMT_DIR", str(tmp_path))
    monkeypatch.setattr(binfmt, "_REGISTER", str(register))
    monkeypatch.setattr(binfmt, "find_emulator", lambda arch: "/static/qemu")

    def race(path, mode="r", **kwargs):
        if path == str(register):
            _write_entry(tmp_path, "cd-static-aarch64", interpreter="/winner", flags="F",
                         magic=QEMU_AARCH64_MAGIC, mask=QEMU_AARCH64_MASK)
            raise FileExistsError("concurrent registration")
        return real_open(path, mode, **kwargs)

    monkeypatch.setattr("builtins.open", race)
    assert binfmt.ensure_handler("aarch64") == ("/winner", "")
