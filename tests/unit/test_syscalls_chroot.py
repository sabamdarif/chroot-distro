import ctypes
import errno
import json
import os
import select
import signal
import struct
import subprocess
import sys
import termios
import threading
import time
import tty
from unittest.mock import MagicMock, Mock, call, patch

import pytest

from chroot_distro.syscalls import chroot


# ── _decode_status ──────────────────────────────────────────────────────────────
def test_decode_status_exited():
    # WIFEXITED status: (code << 8)
    assert chroot._decode_status(5 << 8) == 5


def test_decode_status_signalled():
    # WIFSIGNALED: low 7 bits are the signal number, no 0x7f exited marker.
    assert chroot._decode_status(9) == 128 + 9  # SIGKILL


# ── _read_all ─────────────────────────────────────────────────────────────────
def test_read_all_drains_pipe():
    r, w = os.pipe()
    os.write(w, b"hello world")
    os.close(w)
    assert chroot._read_all(r) == b"hello world"
    os.close(r)


def test_read_all_empty():
    r, w = os.pipe()
    os.close(w)
    assert chroot._read_all(r) == b""
    os.close(r)


# ── ELF PT_INTERP parsing ───────────────────────────────────────────────────────
def _build_elf64(interp: bytes) -> bytes:
    """Minimal 64-bit LE ELF with a single PT_INTERP program header."""
    e_phoff = 64
    e_phentsize = 56
    interp_off = e_phoff + e_phentsize  # place interp string right after the phdr
    buf = bytearray(interp_off + len(interp))
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # 64-bit
    buf[5] = 1  # little-endian
    struct.pack_into("<Q", buf, 32, e_phoff)  # e_phoff
    struct.pack_into("<HH", buf, 54, e_phentsize, 1)  # e_phentsize, e_phnum
    # program header: p_type=PT_INTERP(3), p_offset, p_filesz
    struct.pack_into("<I", buf, e_phoff, 3)
    struct.pack_into("<Q", buf, e_phoff + 8, interp_off)
    struct.pack_into("<Q", buf, e_phoff + 32, len(interp))
    buf[interp_off:] = interp
    return bytes(buf)


def test_read_pt_interp_64():
    data = _build_elf64(b"/lib64/ld-linux-x86-64.so.2\x00")
    assert chroot._read_pt_interp(data, is64=True, endian="<") == "/lib64/ld-linux-x86-64.so.2"


def test_binary_interpreter_reads_elf(tmp_path):
    p = tmp_path / "prog"
    p.write_bytes(_build_elf64(b"/lib/ld.so\x00"))
    assert chroot._binary_interpreter(str(p)) == "/lib/ld.so"


def test_binary_interpreter_not_elf(tmp_path):
    p = tmp_path / "script"
    p.write_bytes(b"#!/bin/sh\n")
    assert chroot._binary_interpreter(str(p)) is None


def test_binary_interpreter_missing_file(tmp_path):
    assert chroot._binary_interpreter(str(tmp_path / "nope")) is None


# ── _try_exec ─────────────────────────────────────────────────────────────────
def test_try_exec_success_calls_execvpe(monkeypatch):
    monkeypatch.setattr(chroot, "IS_TERMUX", False)
    with patch("os.execvpe") as ex:
        chroot._try_exec(["/bin/true"], {})
    ex.assert_called_once_with("/bin/true", ["/bin/true"], {})


@pytest.mark.parametrize(
    ("command", "paths"),
    [
        ("/bin/sh", [b"/bin/sh"]),
        ("sh", [b"/missing/sh", b"/bin/sh"]),
    ],
)
def test_termux_guest_exec_bypasses_host_shim(monkeypatch, command, paths):
    class GuestStarted(Exception):
        pass

    calls = []

    def execve(path, argv, envp):
        calls.append(path)
        assert argv[:] == [os.fsencode(command), b"-l", None]
        assert envp[:] == [b"PATH=/missing:/bin", None]
        if path == b"/bin/sh":
            raise GuestStarted
        ctypes.set_errno(errno.ENOENT)
        return -1

    monkeypatch.setattr(chroot, "IS_TERMUX", True)
    with (
        patch.object(chroot, "get_libc", return_value=Mock(execve=execve)),
        patch("os.execvpe", side_effect=AssertionError("host exec shim called")),
        pytest.raises(GuestStarted),
    ):
        chroot._try_exec([command, "-l"], {"PATH": "/missing:/bin"})

    assert calls == paths


def test_try_exec_reraises_non_enoent(monkeypatch):
    monkeypatch.setattr(chroot, "IS_TERMUX", False)
    with patch("os.execvpe", side_effect=OSError(errno.EPERM, "denied")), pytest.raises(OSError):
        chroot._try_exec(["/bin/x"], {})


def test_try_exec_retries_via_interpreter(tmp_path, monkeypatch):
    monkeypatch.setattr(chroot, "IS_TERMUX", False)
    binary = tmp_path / "prog"
    binary.write_bytes(b"\x7fELF")
    interp = tmp_path / "lib" / "ld.so"
    interp.parent.mkdir()
    interp.write_bytes(b"\x7fELF")

    calls = []

    def fake_execvpe(path, argv, env):
        calls.append((path, argv))
        if len(calls) == 1:
            raise OSError(errno.ENOENT, "not found")
        # second call (via interpreter) "succeeds", just return

    with (
        patch("os.execvpe", side_effect=fake_execvpe),
        patch.object(chroot, "_binary_interpreter", return_value=str(interp)),
    ):
        chroot._try_exec([str(binary), "arg"], {})

    assert calls[0][0] == str(binary)
    assert calls[1][0] == str(interp)
    assert calls[1][1] == [str(interp), str(binary), "arg"]


# ── fork-based machinery (no root needed: chroot fails → child exits 127) ────────
def test_chroot_and_run_captures_child_failure(tmp_path):
    # A non-root process cannot chroot; the child hits the except branch and
    # exits 127. This exercises the full parent capture_output + wait path.
    result = chroot.chroot_and_run(
        str(tmp_path),
        ["/bin/true"],
        capture_output=True,
        text=True,
    )
    assert isinstance(result, subprocess.CompletedProcess)
    # chroot(2) is denied to a non-root process, so the child hits its except
    # branch and exits 127. (The child's stderr message goes to the real fd 2,
    # which pytest's capture replaces, so we assert on the exit code only.)
    assert result.returncode == 127


@pytest.mark.parametrize("json_mode", ["0", "1"])
def test_launch_error_reports_missing_guest_path(tmp_path, monkeypatch, json_mode):
    missing = str(tmp_path / "missing\nshéll")
    monkeypatch.setenv("CD_JSON", json_mode)
    monkeypatch.setattr(chroot, "enter_chroot", lambda *a, **kw: None)
    result = chroot.chroot_and_run(str(tmp_path), [missing], capture_output=True, text=True)

    assert result.returncode == 127
    line, = result.stderr.splitlines()
    message = json.loads(line)["message"] if json_mode == "1" else line
    assert message == f"chroot-distro: [Errno {errno.ENOENT}] {os.strerror(errno.ENOENT)}: {missing!r}"


def test_wait_for_child_decodes_normal_exit():
    pid = os.fork()
    if pid == 0:
        os._exit(3)
    assert chroot._wait_for_child(pid) == 3


# ── _wait_for_child: exit-code decoding and the timeout hard kill ───────────────
def test_wait_for_child_decodes_normal_exit():
    pid = os.fork()
    if pid == 0:
        os._exit(3)
    assert chroot._wait_for_child(pid) == 3


def test_wait_for_child_timeout_kills_child():
    pid = os.fork()
    if pid == 0:
        time.sleep(30)
        os._exit(0)
    assert chroot._wait_for_child(pid, timeout=1) == 128 + signal.SIGKILL


# ── stuck-signal escalation (the GUI-session exit hang) ─────────────────
def test_escalation_fires_once_after_grace(monkeypatch):
    monkeypatch.setattr(chroot, "_ESCALATE_GRACE_SECS", 0.0)
    fired = []
    esc = chroot._StuckSignalEscalation([time.monotonic()], lambda: fired.append(1))
    esc.check()
    assert fired == [1]
    esc.check()
    assert fired == [1]  # one-shot


def test_escalation_holds_until_grace_expires():
    fired = []
    esc = chroot._StuckSignalEscalation([time.monotonic() + 60.0], lambda: fired.append(1))
    esc.check()
    assert fired == []


def test_escalation_ignores_wait_without_signal():
    fired = []
    esc = chroot._StuckSignalEscalation([], lambda: fired.append(1))
    esc.check()
    assert fired == []


def test_wait_for_child_escalation_ends_stuck_wait(monkeypatch):
    # The child ignores the relayed signal; the escalation forces the end.
    monkeypatch.setattr(chroot, "_ESCALATE_GRACE_SECS", 0.0)
    alive = {"value": True}
    swept = []

    def fake_waitpid(pid, options):
        return (0, 0) if alive["value"] else (pid, 0)

    monkeypatch.setattr(os, "waitpid", fake_waitpid)

    def escalate():
        swept.append(1)
        alive["value"] = False

    esc = chroot._StuckSignalEscalation([time.monotonic()], escalate)
    assert chroot._wait_for_child(4242, escalation=esc) == 0
    assert swept == [1]


def test_wait_for_child_with_signals_escalates_stuck_child(monkeypatch):
    # Full wiring: a real SIGTERM reaches the relay handler, is killpg'd to
    # the child's group, and when the child survives it the sweep runs and
    # the wait returns instead of hanging.
    monkeypatch.setattr(chroot, "_ESCALATE_GRACE_SECS", 0.0)
    alive = {"value": True}
    swept = []
    signalled = []

    def fake_waitpid(pid, options):
        return (0, 0) if alive["value"] else (pid, 0)

    def fake_killpg(pid, sig):
        signalled.append((pid, sig))

    monkeypatch.setattr(os, "waitpid", fake_waitpid)
    monkeypatch.setattr(os, "killpg", fake_killpg)

    def escalate():
        swept.append(1)
        alive["value"] = False

    def fire_signal():
        time.sleep(0.05)
        os.kill(os.getpid(), signal.SIGTERM)

    threading.Thread(target=fire_signal).start()
    rc = chroot._wait_for_child_with_signals(4242, escalate=escalate)
    assert swept == [1]
    assert signalled == [(4242, signal.SIGTERM)]
    assert rc == 0


def test_wait_for_child_with_signals_no_escalation_when_child_exits(monkeypatch):
    monkeypatch.setattr(chroot, "_ESCALATE_GRACE_SECS", 0.0)
    swept = []
    monkeypatch.setattr(os, "waitpid", lambda pid, options: (pid, 0))
    monkeypatch.setattr(os, "killpg", lambda pid, sig: None)
    rc = chroot._wait_for_child_with_signals(4242, escalate=lambda: swept.append(1))
    assert swept == []
    assert rc == 0


def test_pty_copy_loop_exits_once_child_dead_and_pty_quiet(monkeypatch):
    # A GUI session's orphans hold the pty slave open after the shell died:
    # the relay must stop on child death plus a quiet pty, not wait for an
    # EOF that never comes.
    monkeypatch.setattr(chroot.select, "select", lambda fds, *a, **k: ([], [], []))
    poll_child = Mock(return_value=True)
    r, w = os.pipe()
    try:
        assert chroot._pty_copy_loop(r, poll_child) is None
    finally:
        os.close(r)
        os.close(w)
    poll_child.assert_called_once_with()


@pytest.mark.parametrize("master_closed", [False, True])
def test_pty_relay_escalates_only_while_child_is_alive(monkeypatch, master_closed):
    monkeypatch.setattr(chroot, "_ESCALATE_GRACE_SECS", 0.0)
    master, slave = os.openpty()
    os.close(slave)
    ready = ([master], [], []) if master_closed else ([], [], [])
    monkeypatch.setattr(select, "select", Mock(return_value=ready))
    escalation = Mock()
    killpg = Mock()
    polls = 0

    def fake_waitpid(pid, options):
        nonlocal polls
        polls += 1
        if polls == (2 if master_closed else 1):
            signal.raise_signal(signal.SIGTERM)
        return (pid, 23 << 8) if escalation.called else (0, 0)

    monkeypatch.setattr(os, "waitpid", fake_waitpid)
    monkeypatch.setattr(os, "killpg", killpg)
    assert chroot._pty_relay(master, 4242, escalate=escalation) == 23
    expected = [call(4242, signal.SIGHUP)] if master_closed else []
    assert killpg.call_args_list == [*expected, call(4242, signal.SIGTERM)]
    escalation.assert_called_once_with()


def test_pty_copy_loop_host_eof_drains_ready_output_and_returns(monkeypatch):
    reads = iter(((0, b""), (8, b"last output")))
    select_mock = Mock(return_value=([0, 8], [], []))
    monkeypatch.setattr(chroot.select, "select", select_mock)
    monkeypatch.setattr(chroot.sys, "__stdout__", object())

    def read(fd, size):
        expected, data = next(reads)
        assert fd == expected
        return data

    written = []
    monkeypatch.setattr(os, "read", read)
    monkeypatch.setattr(os, "write", lambda fd, data: written.append((fd, bytes(data))) or len(data))
    assert chroot._pty_copy_loop(8, lambda: False) is None
    select_mock.assert_called_once()
    assert written == [(1, b"last output")]


def test_pty_copy_loop_relays_master_output_while_child_alive(monkeypatch):
    master, slave = os.openpty()
    os.write(slave, b"\xffhello")
    written = []

    def fake_write(fd, data):
        written.append((fd, bytes(data)))
        return min(2, len(data))

    polls = {"n": 0}

    def fake_select(fds, *a, **k):
        polls["n"] += 1
        return ([master], [], []) if polls["n"] == 1 else ([], [], [])

    monkeypatch.setattr(os, "write", fake_write)
    monkeypatch.setattr(chroot.select, "select", fake_select)
    try:
        assert chroot._pty_copy_loop(master, lambda: bool(written)) is None
    finally:
        os.close(master)
        os.close(slave)
    assert written == [(1, b"\xffhello"), (1, b"ello"), (1, b"lo")]


@pytest.mark.parametrize("status, expected", [(23 << 8, 23), (0, 0), (signal.SIGTERM, 143), (None, 0)])
def test_pty_relay_drains_output_after_child_exit(monkeypatch, status, expected):
    master_fd, slave_fd = os.openpty()
    attrs = object()
    signals = (signal.SIGWINCH, signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGTSTP)
    handlers = {sig: signal.getsignal(sig) for sig in signals}
    waitpid = Mock(return_value=(4242, status), side_effect=ChildProcessError if status is None else None)
    killpg = Mock()

    def read_master(fd, size):
        signal.raise_signal(signal.SIGTERM)
        return b"buffered output"

    read = Mock(side_effect=read_master)
    write = Mock(return_value=len(b"buffered output"))
    restore = Mock()
    monkeypatch.setattr(chroot.select, "select", Mock(side_effect=[([0, master_fd], [], []), ([], [], [])]))
    monkeypatch.setattr(os, "waitpid", waitpid)
    monkeypatch.setattr(os, "killpg", killpg)
    monkeypatch.setattr(os, "read", read)
    monkeypatch.setattr(os, "write", write)
    monkeypatch.setattr(termios, "tcgetattr", Mock(return_value=attrs))
    monkeypatch.setattr(termios, "tcsetattr", restore)
    monkeypatch.setattr(tty, "setraw", Mock())

    try:
        assert chroot._pty_relay(master_fd, 4242) == expected
        read.assert_called_once_with(master_fd, 4096)
        write.assert_called_once_with(1, b"buffered output")
        waitpid.assert_called_once_with(4242, os.WNOHANG)
        killpg.assert_not_called()
        restore.assert_called_once_with(0, termios.TCSAFLUSH, attrs)
        assert {sig: signal.getsignal(sig) for sig in signals} == handlers
        with pytest.raises(OSError) as exc:
            os.fstat(master_fd)
        assert exc.value.errno == errno.EBADF
    finally:
        os.close(slave_fd)


def test_pty_relay_waits_when_master_closes_before_child_is_reaped(monkeypatch):
    master_fd, slave_fd = os.openpty()
    os.close(slave_fd)
    waitpid = Mock(side_effect=[(0, 0), (4242, 42 << 8)])
    monkeypatch.setattr(chroot.select, "select", Mock(return_value=([master_fd], [], [])))
    monkeypatch.setattr(os, "waitpid", waitpid)

    assert chroot._pty_relay(master_fd, 4242) == 42
    assert waitpid.call_args_list == [call(4242, os.WNOHANG), call(4242, os.WNOHANG)]


@pytest.mark.parametrize("outcome, expected", [("live", 23), ("reaped", 23), ("echild", 0), ("interrupt", None)])
def test_pty_relay_defers_signals_during_child_poll(monkeypatch, outcome, expected):
    master, slave = os.openpty()
    os.close(slave)
    original_handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGTSTP, signal.SIGWINCH)}
    signals = Mock()
    resize = Mock()

    def poll(pid, options):
        for sig in original_handlers:
            signal.raise_signal(sig)
        assert signals.mock_calls == []
        if outcome == "interrupt":
            raise KeyboardInterrupt
        if outcome == "echild":
            raise ChildProcessError
        return (0, 0) if outcome == "live" else (pid, 23 << 8)

    def restore_terminal(*args):
        if outcome == "interrupt":
            signal.raise_signal(signal.SIGTERM)

    monkeypatch.setattr(chroot.select, "select", Mock(return_value=([master], [], [])))
    wait_steps = iter((poll, lambda pid, options: (pid, 23 << 8)))
    monkeypatch.setattr(os, "waitpid", lambda pid, options: next(wait_steps)(pid, options))
    monkeypatch.setattr(os, "killpg", signals.killpg)
    monkeypatch.setattr(os, "kill", signals.kill)
    monkeypatch.setattr(chroot, "_copy_terminal_size", resize)
    monkeypatch.setattr(termios, "tcgetattr", Mock(return_value=object()))
    monkeypatch.setattr(termios, "tcsetattr", restore_terminal)
    monkeypatch.setattr(tty, "setraw", Mock())

    if outcome == "interrupt":
        with pytest.raises(KeyboardInterrupt):
            chroot._pty_relay(master, 4242)
        assert signals.mock_calls == []
    else:
        assert chroot._pty_relay(master, 4242) == expected
        expected_calls = [call.kill(os.getpid(), signal.SIGTSTP)]
        if outcome == "live":
            expected_calls[:0] = [call.killpg(4242, signal.SIGTERM), call.kill(4242, signal.SIGTSTP)]
        assert signals.mock_calls == expected_calls
    resize.assert_called_once_with(0, master)
    assert {sig: signal.getsignal(sig) for sig in original_handlers} == original_handlers
    with pytest.raises(OSError) as exc:
        os.fstat(master)
    assert exc.value.errno == errno.EBADF


@pytest.mark.parametrize("reaped", [False, True])
@pytest.mark.parametrize("error", [BrokenPipeError(errno.EPIPE, "Broken pipe"), None])
def test_pty_relay_cleans_up_before_reporting_stdout_failure(monkeypatch, reaped, error):
    master_fd, slave_fd = os.openpty()
    os.close(slave_fd)
    attrs = object()
    signals = (signal.SIGWINCH, signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGTSTP)
    handlers = {sig: signal.getsignal(sig) for sig in signals}
    restore = Mock()

    def check_restored():
        restore.assert_called_once_with(0, termios.TCSAFLUSH, attrs)
        with pytest.raises(OSError) as exc:
            os.fstat(master_fd)
        assert exc.value.errno == errno.EBADF

    def final_poll():
        check_restored()
        for sig in (signal.SIGWINCH, signal.SIGTSTP):
            assert signal.getsignal(sig) == handlers[sig]
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            assert signal.getsignal(sig) != handlers[sig]
        return 4242, 23 << 8

    first_poll = (4242, 0) if reaped else (0, 0)
    wait = Mock(side_effect=lambda pid, options: first_poll if wait.call_count == 1 else final_poll())
    write = Mock(side_effect=[2, error if error is not None else 0])
    monkeypatch.setattr(chroot.select, "select", Mock(return_value=([master_fd], [], [])))
    monkeypatch.setattr(os, "waitpid", wait)
    monkeypatch.setattr(os, "read", Mock(return_value=b"abcdef"))
    monkeypatch.setattr(os, "write", write)
    monkeypatch.setattr(termios, "tcgetattr", Mock(return_value=attrs))
    monkeypatch.setattr(termios, "tcsetattr", restore)
    monkeypatch.setattr(tty, "setraw", Mock())

    with pytest.raises(chroot.PtyOutputError) as exc:
        chroot._pty_relay(master_fd, 4242)
    assert exc.value.errno == (errno.EPIPE if error is not None else errno.EIO)
    if error is not None:
        assert exc.value.__cause__ is error
    assert write.call_args_list == [call(1, b"abcdef"), call(1, b"cdef")]
    assert wait.call_args_list == [call(4242, os.WNOHANG)] * (1 if reaped else 2)
    check_restored()
    assert {sig: signal.getsignal(sig) for sig in signals} == handlers


_PTY_STDOUT_PROBE = """
import errno
import os
import sys
import termios

from chroot_distro.syscalls.chroot import PtyOutputError, _pty_relay, _setup_child_pty

mode, path = sys.argv[1:]
if mode in ('absent', 'silent'):
    sys.stdout = sys.__stdout__ = None
    with open(path, 'r+b') as reused:
        os.dup2(reused.fileno(), 1)
attrs = termios.tcgetattr(0)
master, slave = os.openpty()
pid = os.fork()
if pid == 0:
    _setup_child_pty(master, slave)
    if mode != 'silent':
        os.write(1, b'guest output')
    os._exit(23)
os.close(slave)
try:
    result = _pty_relay(master, pid)
except PtyOutputError as exc:
    assert exc.errno == {'pipe': errno.EPIPE, 'full': errno.ENOSPC, 'absent': errno.EBADF}[mode]
else:
    assert mode == 'silent' and result == 23
assert termios.tcgetattr(0) == attrs
try:
    os.waitpid(pid, os.WNOHANG)
except ChildProcessError:
    pass
else:
    raise AssertionError('child was not reaped')
"""


@pytest.mark.skipif(sys.platform != "linux", reason="Requires Linux PTYs and /dev/full")
@pytest.mark.parametrize("mode", ["pipe", "full", "absent", "silent"])
def test_pty_relay_real_stdout_sinks(tmp_path, mode):
    reused = tmp_path / "reused-fd"
    reused.write_bytes(b"host file")
    stdin_master, stdin_slave = os.openpty()
    output = subprocess.PIPE
    if mode == "pipe":
        reader, output = os.pipe()
        os.close(reader)
    elif mode == "full":
        output = os.open("/dev/full", os.O_WRONLY)
    try:
        result = subprocess.run(
            [sys.executable, "-c", _PTY_STDOUT_PROBE, mode, str(reused)],
            stdin=stdin_slave, stdout=output, stderr=subprocess.PIPE, timeout=10,
        )
    finally:
        if output != subprocess.PIPE:
            os.close(output)
        os.close(stdin_slave)
        os.close(stdin_master)
    assert result.returncode == 0, result.stderr.decode()
    assert reused.read_bytes() == b"host file"


_PTY_FINAL_WAIT_PROBE = """
import errno
import os
import signal
import sys
import termios
import threading

from chroot_distro.syscalls.chroot import PtyOutputError, _pty_relay, _setup_child_pty

mode = sys.argv[1]
attrs = termios.tcgetattr(0)
original_term = signal.getsignal(signal.SIGTERM)
master, slave = os.openpty()
ready_r, ready_w = os.pipe()
stop_r, stop_w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(ready_r)
    os.close(stop_w)
    _setup_child_pty(master, slave)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, lambda *_: os._exit(43))
    if mode == 'full':
        os.write(1, b'guest output')
    else:
        for fd in (0, 1, 2):
            os.close(fd)
    os.close(ready_w)
    os.read(stop_r, 1)
    os._exit(99)

os.close(slave)
os.close(ready_w)
os.close(stop_r)
os.read(ready_r, 1)
os.close(ready_r)

master_closed = False
final_wait = threading.Event()
relay_done = threading.Event()
close = os.close

def track_close(fd):
    global master_closed
    close(fd)
    if fd == master:
        master_closed = True

def terminate_relay():
    if final_wait.wait(3):
        os.kill(os.getpid(), signal.SIGTERM)
    relay_done.wait(3)
    close(stop_w)

os.close = track_close
sender = threading.Thread(target=terminate_relay)
sender.start()
waitpid = os.waitpid
statuses = []

def track_wait(pid, options):
    if master_closed:
        final_wait.set()
    wpid, status = waitpid(pid, options)
    if wpid:
        statuses.append(os.waitstatus_to_exitcode(status))
    return wpid, status

os.waitpid = track_wait
try:
    result = _pty_relay(master, pid)
except PtyOutputError as exc:
    assert mode == 'full' and exc.errno == errno.ENOSPC, exc
else:
    assert mode == 'eof' and result == 43, result
finally:
    relay_done.set()
sender.join()
assert statuses == [43], statuses
assert signal.getsignal(signal.SIGTERM) == original_term
assert termios.tcgetattr(0) == attrs
"""


@pytest.mark.skipif(sys.platform != "linux", reason="Requires Linux PTYs and /dev/full")
@pytest.mark.parametrize("mode", ["eof", "full"])
def test_pty_relay_forwards_sigterm_after_closing_master(mode):
    stdin_master, stdin_slave = os.openpty()
    try:
        with open("/dev/full", "wb") as output:
            result = subprocess.run(
                [sys.executable, "-c", _PTY_FINAL_WAIT_PROBE, mode],
                stdin=stdin_slave, stdout=output, stderr=subprocess.PIPE, timeout=10,
            )
    finally:
        os.close(stdin_slave)
        os.close(stdin_master)
    assert result.returncode == 0, result.stderr.decode()


# ── _close_fds_above: the pre-exec descriptor sweep ─────────────────────────────
def test_close_fds_above_closes_unkept_keeps_kept():
    # Child inherits an extra fd; the sweep must close it and keep the one
    # named in *keep*. Reported through the kept pipe so no probe fd pollutes
    # the layout.
    r, w = os.pipe()
    extra = os.open(os.devnull, os.O_RDONLY)
    pid = os.fork()
    if pid == 0:
        os.close(r)
        chroot._close_fds_above((w,))
        try:
            os.fstat(extra)
            alive = 1
        except OSError:
            alive = 0
        try:
            os.fstat(w)
            kept = 1
        except OSError:
            kept = 0
        os._exit(alive * 2 + kept)
    _, status = os.waitpid(pid, 0)
    assert os.WEXITSTATUS(status) == 1  # extra closed, keep survived
    os.close(r)
    os.close(w)
    os.close(extra)


def test_close_fds_above_no_keep_closes_everything():
    r, w = os.pipe()
    extra = os.open(os.devnull, os.O_RDONLY)
    pid = os.fork()
    if pid == 0:
        chroot._close_fds_above(())
        try:
            os.fstat(extra)
            alive = 1
        except OSError:
            alive = 0
        os._exit(alive)
    _, status = os.waitpid(pid, 0)
    assert os.WEXITSTATUS(status) == 0
    os.close(r)
    os.close(w)
    os.close(extra)


def test_close_fds_above_proc_fallback_closes_unkept(monkeypatch):
    # Force the /proc/self/fd walk (the pre-5.9 path) and check it still closes.
    monkeypatch.setattr(chroot, "_close_range_available", lambda: False)
    r, w = os.pipe()
    extra = os.open(os.devnull, os.O_RDONLY)
    pid = os.fork()
    if pid == 0:
        chroot._close_fds_above((w,))
        try:
            os.fstat(extra)
            alive = 1
        except OSError:
            alive = 0
        os._exit(alive)
    _, status = os.waitpid(pid, 0)
    assert os.WEXITSTATUS(status) == 0
    os.close(r)
    os.close(w)
    os.close(extra)


def test_spawn_detached_sweep_keeps_keep_fds(tmp_path):
    # spawn_detached closes everything above 2 except keep_fds, then the guest
    # setup runs. The setup callable reports through a file: the report pipe
    # would itself be swept, being above 2 and not kept.
    out = str(tmp_path / "survivors")
    leak = os.open(os.devnull, os.O_RDONLY)
    leak2 = os.open(os.devnull, os.O_RDONLY)

    def setup() -> None:
        alive = 0
        for fd in (leak, leak2):
            try:
                os.fstat(fd)
                alive += 1
            except OSError:
                pass
        with open(out, "w") as fh:
            fh.write(str(alive))

    devnull = os.open(os.devnull, os.O_RDONLY)
    pid = chroot.spawn_detached(
        ["/bin/true"],
        env={},
        stdin_fd=devnull,
        stdout_fd=devnull,
        stderr_fd=devnull,
        keep_fds=(leak,),
        setup=setup,
    )
    os.close(devnull)
    os.waitpid(pid, 0)
    # leak survives (kept), leak2 is closed by the sweep.
    assert open(out).read() == "1"
    os.close(leak)
    os.close(leak2)


# ── _join_session_keyring ───────────────────────────────────────────────────────
def test_join_session_keyring_calls_keyctl(monkeypatch):
    fake_libc = MagicMock()
    fake_libc.syscall.return_value = 42
    probe = Mock()
    monkeypatch.setattr(chroot, "IS_TERMUX", False)
    monkeypatch.setattr(chroot, "_legacy_fscrypt_descriptor", probe)
    monkeypatch.setattr(chroot, "syscall_libc", lambda: fake_libc)

    with patch("chroot_distro.arch.get_device_cpu_arch", return_value="x86_64"):
        chroot._join_session_keyring()
    # A null name creates a fresh anonymous session keyring.
    args = fake_libc.syscall.call_args.args
    assert args[0].value == 250
    assert args[1].value == 1
    assert args[2].value is None
    probe.assert_not_called()


def test_join_session_keyring_tolerates_enosys(monkeypatch):
    fake_libc = MagicMock()

    def failing(*a):
        ctypes.set_errno(errno.ENOSYS)
        return -1

    fake_libc.syscall.side_effect = failing
    monkeypatch.setattr(chroot, "syscall_libc", lambda: fake_libc)

    with patch("chroot_distro.arch.get_device_cpu_arch", return_value="x86_64"):
        chroot._join_session_keyring()  # must not raise


def test_join_session_keyring_unknown_arch_skips(monkeypatch):
    fake_libc = MagicMock()
    monkeypatch.setattr(chroot, "syscall_libc", lambda: fake_libc)
    with patch("chroot_distro.arch.get_device_cpu_arch", return_value="mips"):
        chroot._join_session_keyring()
    fake_libc.syscall.assert_not_called()


@pytest.mark.parametrize("kernel_arch, keyctl_nr", [("aarch64", 311), ("x86_64", 288)])
def test_termux_keyring_uses_32bit_python_abi(monkeypatch, kernel_arch, keyctl_nr):
    libc = Mock()
    libc.syscall.return_value = 42
    monkeypatch.setattr(chroot, "IS_TERMUX", True)
    monkeypatch.setattr(chroot, "syscall_libc", lambda: libc)
    monkeypatch.setattr(chroot, "_legacy_fscrypt_descriptor", lambda: None)
    monkeypatch.setattr(ctypes, "sizeof", lambda scalar: 4)
    with patch("chroot_distro.arch.get_device_cpu_arch", return_value=kernel_arch):
        chroot._join_session_keyring()
    assert libc.syscall.call_args.args[0].value == keyctl_nr


@pytest.mark.parametrize(
    "policy_errno, version, key_status, descriptor",
    [
        (None, 0, 1, b"00ff010203040506"),
        (None, 0, 2, None),
        (None, 0, -errno.ENOTTY, b"00ff010203040506"),
        (None, 0, -errno.EACCES, b"00ff010203040506"),
        (errno.ENODATA, 0, None, None),
        (errno.ENOTTY, 0, None, None),
        (errno.EACCES, 0, None, chroot._KeyringLookup.BY_NAME),
        (errno.EPERM, 0, None, chroot._KeyringLookup.BY_NAME),
        (None, 2, None, None),
    ],
)
def test_legacy_fscrypt_descriptor(monkeypatch, policy_errno, version, key_status, descriptor):
    raw_descriptor = bytes.fromhex("00ff010203040506")

    def ioctl(fd, request, arg):
        assert fd == 99
        if request == 0x400C6615:
            assert len(arg) == 12
            if policy_errno is not None:
                raise OSError(policy_errno, "policy")
            arg[:] = bytes([version, 0, 0, 0]) + raw_descriptor
            return 0
        assert request == 0xC080661A
        assert arg == (1).to_bytes(4, sys.byteorder) + bytes(4) + raw_descriptor + bytes(112)
        assert key_status is not None
        if key_status < 0:
            raise OSError(-key_status, "key status")
        arg[64:68] = key_status.to_bytes(4, sys.byteorder)
        return 0

    with monkeypatch.context() as m:
        m.setenv("CD_ANDROID_FSCRYPT_KEYRING", "1")
        open_root = Mock(return_value=99)
        close_root = Mock()
        m.setattr(chroot.os, "open", open_root)
        m.setattr(chroot.os, "close", close_root)
        m.setattr(chroot.fcntl, "ioctl", ioctl)
        assert chroot._legacy_fscrypt_descriptor() == descriptor
    open_root.assert_called_once_with("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    close_root.assert_called_once_with(99)


@pytest.mark.parametrize(
    "parent, ring_name, prefix",
    [
        (-3, b"fscrypt", b"fscrypt:"),
        (-3, b"e4crypt", b"f2fs:"),
        (-5, b"e4crypt", b"ext4:"),
        (None, b"fscrypt", b"ext4:"),
    ],
)
def test_termux_keyring_requires_a_matching_rootfs_key(monkeypatch, parent, ring_name, prefix):
    monkeypatch.setenv("CD_ANDROID_FSCRYPT_KEYRING", "1")
    descriptor = bytes.fromhex("0123456789abcdef")
    rings = {
        (-3, b"keyring", b"fscrypt"): 31,
        (31, b"logon", b"ext4:0000000000000000"): 70,
    }
    if parent is not None:
        rings[parent, b"keyring", ring_name] = 32
        rings[32, b"logon", prefix + b"0123456789abcdef"] = 71
    changes = []

    def ioctl(fd, request, arg):
        if request == 0x400C6615:
            arg[:] = bytes(4) + descriptor
            return 0
        raise OSError(errno.EACCES, "key management ioctl denied")

    def syscall(nr, *args):
        if nr.value == 218:
            kind, name, callout, dest = args
            assert (kind, callout, dest) == (b"keyring", None, 0)
            assert parent in (-5, None), "the session keyring already holds the filesystem key"
            return rings.get((-5, kind, name), -1)
        assert nr.value == 219
        values = tuple(arg.value for arg in args)
        if values[0] == 10:
            _, ring, kind, name, dest = values
            assert dest == 0
            return rings.get((ring, kind, name), -1)
        changes.append(values)
        return 42 if values == (1, None) else 0

    monkeypatch.setattr(chroot, "IS_TERMUX", True)
    monkeypatch.setattr(chroot.fcntl, "ioctl", ioctl)
    monkeypatch.setattr(ctypes, "sizeof", lambda scalar: 8)
    monkeypatch.setattr(chroot, "syscall_libc", lambda: Mock(syscall=syscall))
    with patch("chroot_distro.arch.get_device_cpu_arch", return_value="aarch64"):
        chroot._join_session_keyring()
    if parent is None:
        assert changes == [(1, None)]
    else:
        assert changes == [(8, 32, -2), (1, None), (8, 32, 42), (9, 32, -2)]


@pytest.mark.parametrize("override,found", [("0", False), ("1", True), ("1", False), (None, True), (None, False)])
def test_denied_android_policy_keyring(monkeypatch, override, found):
    if override is None:
        monkeypatch.delenv("CD_ANDROID_FSCRYPT_KEYRING", raising=False)
    else:
        monkeypatch.setenv("CD_ANDROID_FSCRYPT_KEYRING", override)

    def ioctl(fd, request, arg):
        if request == chroot._FS_IOC_GET_ENCRYPTION_POLICY:
            raise PermissionError(errno.EACCES, "policy denied")
        assert override is None
        if request == chroot._FS_IOC_GETFLAGS:
            arg[:] = (0x800).to_bytes(4, sys.byteorder)
            return 0
        assert (request, arg) == (chroot._FS_IOC_GET_ENCRYPTION_KEY_STATUS, 0)
        raise OSError(errno.ENOTTY, "legacy filesystem")

    monkeypatch.setattr(chroot, "IS_TERMUX", True)
    monkeypatch.setattr(chroot.fcntl, "ioctl", ioctl)
    monkeypatch.setattr(ctypes, "sizeof", lambda scalar: 8)
    searches = []
    changes = []

    def syscall(nr, *args):
        if nr.value == 218:
            kind, name, callout, dest = args
            assert kind == b"keyring" and callout is None and dest == 0
            searches.append(name)
            return 31 if found and name == b"e4crypt" else -1
        assert nr.value == 219
        values = tuple(arg.value for arg in args)
        if values[0] == 10:
            _, parent, kind, name, dest = values
            assert (parent, kind, dest) == (-3, b"keyring", 0)
            searches.append(name)
            return -1
        changes.append(values)
        return 42 if values == (1, None) else 0

    monkeypatch.setattr(chroot, "syscall_libc", lambda: Mock(syscall=syscall))
    with patch("chroot_distro.arch.get_device_cpu_arch", return_value="aarch64"):
        if override == "1" and not found:
            with pytest.raises(OSError, match="neither fscrypt nor e4crypt") as error:
                chroot._join_session_keyring()
            assert error.value.errno == errno.ENOKEY
            assert not changes
        else:
            chroot._join_session_keyring()
            assert changes == ([(8, 31, -2), (1, None), (8, 31, 42), (9, 31, -2)] if found else [(1, None)])
    assert searches == ([] if override == "0" else [b"fscrypt", b"e4crypt"] * 2)


@pytest.mark.parametrize(
    "flags, status_errno, expected",
    [
        (0x80800, errno.EACCES, chroot._KeyringLookup.REQUIRE_LOGON_KEY),
        (0x80000, None, None),
        (None, None, None),
        (0x80800, errno.EFAULT, None),
    ],
)
def test_denied_android_policy_selects_only_confirmed_legacy_storage(monkeypatch, flags, status_errno, expected):
    monkeypatch.delenv("CD_ANDROID_FSCRYPT_KEYRING", raising=False)

    def ioctl(fd, request, arg):
        if request == chroot._FS_IOC_GET_ENCRYPTION_POLICY:
            raise PermissionError(errno.EACCES, "policy denied")
        if request == chroot._FS_IOC_GETFLAGS:
            if flags is None:
                raise PermissionError(errno.EACCES, "flags denied")
            arg[:] = flags.to_bytes(4, sys.byteorder)
            return 0
        assert (request, arg) == (chroot._FS_IOC_GET_ENCRYPTION_KEY_STATUS, 0)
        assert status_errno is not None
        raise OSError(status_errno, "key status")

    monkeypatch.setattr(chroot.fcntl, "ioctl", ioctl)
    assert chroot._legacy_fscrypt_descriptor() == expected


@pytest.mark.parametrize(
    "member_description, expected",
    [
        (b"logon;0;0;3f010000;ext4:0123456789abcdef", 32),
        (b"logon;0;0;3f010000;f2fs:0123456789abcdef", 32),
        (b"logon;0;0;3f010000;fscrypt:0123456789abcdef", 32),
        (b"fscrypt-provisioning;0;0;3f010000;fscrypt:0123456789abcdef", None),
        (b"user;0;0;3f010000;ext4:0123456789abcdef", None),
        (b"logon;0;0;3f010000;ext4:other", None),
        (None, None),
    ],
)
def test_hidden_policy_requires_a_legacy_logon_key_in_the_named_ring(member_description, expected):
    def keyctl(command, key, *args):
        if command == chroot.KEYCTL_SEARCH:
            kind, name, dest = args
            assert (kind.value, dest.value) == (b"keyring", 0)
            return {b"fscrypt": 31, b"e4crypt": 32}[name.value]
        if command == chroot.KEYCTL_READ:
            assert key.value in (31, 32)
            if key.value == 31:
                return 0
            members, size = args
            if size:
                members[0] = 73
            return 4
        assert command == chroot.KEYCTL_DESCRIBE and key.value == 73
        if member_description is None:
            return -1
        buffer, size = args
        buffer.value = member_description
        return len(member_description) + 1

    assert chroot._find_legacy_fscrypt_keyring(keyctl, chroot._KeyringLookup.REQUIRE_LOGON_KEY) == expected


@pytest.mark.parametrize("failure", [None, "process link", "join", "session link", "unlink"])
def test_enter_chroot_transfers_keyring_before_guest_setup(monkeypatch, failure):
    operations = {
        (8, 31, -2): "process link",
        (1, None): "join",
        (8, 31, 42): "session link",
        (9, 31, -2): "unlink",
    }
    order = []

    def syscall(nr, *args):
        assert nr.value == 219
        operation = operations[tuple(arg.value for arg in args)]
        order.append(operation)
        if operation == failure:
            ctypes.set_errno(errno.EACCES)
            return -1
        return 42 if operation == "join" else 0

    monkeypatch.setattr(chroot, "IS_TERMUX", True)
    monkeypatch.setattr(ctypes, "sizeof", lambda scalar: 8)
    monkeypatch.setattr(chroot, "_legacy_fscrypt_descriptor", lambda: order.append("probe") or b"0123456789abcdef")
    monkeypatch.setattr(chroot, "_find_legacy_fscrypt_keyring", lambda *a: 31)
    monkeypatch.setattr(chroot, "syscall_libc", lambda: Mock(syscall=syscall))
    monkeypatch.setattr(chroot, "get_libc", Mock())
    monkeypatch.setattr(chroot, "should_set_no_new_privs", lambda: False)
    monkeypatch.setattr(chroot, "should_install_seccomp", lambda: True)
    monkeypatch.setattr(os, "chroot", lambda path: order.append("chroot"))
    monkeypatch.setattr(os, "chdir", lambda path: order.append("chdir"))
    monkeypatch.setattr(chroot, "install_guest_filter", Mock(side_effect=lambda: order.append("seccomp") or True))
    monkeypatch.setattr(os, "setuid", lambda uid: order.append("setuid"))

    with patch("chroot_distro.arch.get_device_cpu_arch", return_value="aarch64"):
        if failure is None:
            chroot.enter_chroot("/rootfs", uid=1000)
            assert order == [
                "chroot",
                "chdir",
                "probe",
                "process link",
                "join",
                "session link",
                "unlink",
                "seccomp",
                "setuid",
            ]
        else:
            with pytest.raises(OSError, match="keyctl KEYCTL_") as exc:
                chroot.enter_chroot("/rootfs", uid=1000)
            assert exc.value.errno == errno.EACCES
            steps = list(operations.values())
            attempted = steps[: steps.index(failure) + 1]
            if failure in ("join", "session link"):
                attempted.append("unlink")
            assert order == ["chroot", "chdir", "probe", *attempted]


# ── no_new_privs ────────────────────────────────────────────────────────────────
def test_should_set_no_new_privs_env(monkeypatch):
    monkeypatch.delenv("CD_NO_NEW_PRIVS", raising=False)
    assert chroot.should_set_no_new_privs() is False
    monkeypatch.setenv("CD_NO_NEW_PRIVS", "1")
    assert chroot.should_set_no_new_privs() is True
    monkeypatch.setenv("CD_NO_NEW_PRIVS", "0")
    assert chroot.should_set_no_new_privs() is False


def test_set_no_new_privs_calls_prctl():
    calls = []
    with patch.object(chroot, "libc_prctl", side_effect=lambda *a: calls.append(a) or 0):
        chroot._set_no_new_privs()
    assert calls[0][0] == 38  # PR_SET_NO_NEW_PRIVS
    assert calls[0][1] == 1


def test_close_range_probe_closes_no_stdio():
    # The availability probe once used the range [2, 2], which closed fd 2
    # itself: in a forked child fd 2 is the PTY the whole session talks
    # through, and the guest went mute. The probe must touch nothing.
    import ctypes

    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        libc.syscall(436, 0xFFFFFFFF, 0xFFFFFFFF, 0)
        try:
            os.fstat(w)
            alive = 1
        except OSError:
            alive = 0
        # fd 2 must survive the probe too: write to it and check for EBADF.
        try:
            os.fstat(2)
            fd2 = 1
        except OSError:
            fd2 = 0
        os._exit((alive << 1) | fd2)
    _, status = os.waitpid(pid, 0)
    code = os.WEXITSTATUS(status)
    assert code == 3  # pipe fd alive AND fd 2 alive
    os.close(r)
    os.close(w)


# ── enter_chroot: the mapped-id regain lands after the chroot ───────────────────
def test_enter_chroot_regain_ids_after_chroot(monkeypatch):
    # A setns-entered Tier B child re-asserts its mapped id inside
    # enter_chroot: before the chroot the subordinate id cannot traverse the
    # rootfs path, and the regain needs the CAP_SETUID the cap drop takes.
    from chroot_distro.syscalls import nsenter

    order = []
    monkeypatch.setattr(os, "chroot", lambda p: order.append("chroot"))
    monkeypatch.setattr(os, "chdir", lambda p: order.append("chdir"))
    monkeypatch.setattr(nsenter, "_regain_mapped_root", lambda: order.append("regain"))
    monkeypatch.setattr(chroot, "_join_session_keyring", lambda: None)
    monkeypatch.setattr(chroot, "install_guest_filter", lambda: None)
    monkeypatch.setattr(chroot, "should_set_no_new_privs", lambda: False)

    chroot.enter_chroot("/rootfs", regain_ids=True)
    assert order == ["chroot", "chdir", "regain"]

    order.clear()
    chroot.enter_chroot("/rootfs")
    assert order == ["chroot", "chdir"]


def test_enter_chroot_preloads_libc_before_chrooting(monkeypatch):
    """libc must be loaded before chroot(2): inside the chroot dlopen cannot
    reach the host's libc (bionic lives outside the guest root on Android)."""
    order = []
    monkeypatch.setattr(chroot, "get_libc", lambda: order.append("libc") or MagicMock())
    monkeypatch.setattr(chroot.os, "chroot", lambda path: order.append("chroot"))
    monkeypatch.setattr(chroot.os, "chdir", lambda path: None)
    monkeypatch.setattr(chroot, "_join_session_keyring", lambda: None)
    monkeypatch.setattr(chroot, "should_set_no_new_privs", lambda: False)
    monkeypatch.setattr(chroot, "install_guest_filter", lambda: None)

    chroot.enter_chroot("/fake/rootfs")

    assert order == ["libc", "chroot"]


@pytest.mark.parametrize("strict", [False, True])
def test_native_workdir_uses_guest_credentials_and_login_fallback(monkeypatch, strict):
    steps = []
    monkeypatch.setattr(chroot, "get_libc", lambda: None)
    monkeypatch.setattr(chroot, "_join_session_keyring", lambda: None)
    monkeypatch.setattr(chroot, "install_guest_filter", lambda: None)
    monkeypatch.setattr(os, "chroot", lambda path: steps.append(("chroot", path)))
    monkeypatch.setattr(os, "setgroups", lambda groups: steps.append(("groups", groups)))
    monkeypatch.setattr(os, "setgid", lambda gid: steps.append(("gid", gid)))
    monkeypatch.setattr(os, "setuid", lambda uid: steps.append(("uid", uid)))

    def chdir(path):
        steps.append(("cwd", path))
        if path == "/missing":
            raise FileNotFoundError(path)

    monkeypatch.setattr(os, "chdir", chdir)
    workdir = dict(workdir="/missing", fallback_workdir=None if strict else "/fallback")
    if strict:
        with pytest.raises(FileNotFoundError):
            chroot.enter_chroot("/guest", uid=1000, gid=1001, groups=[], **workdir)
    else:
        chroot.enter_chroot("/guest", uid=1000, gid=1001, groups=[], **workdir)
    expected_steps = [
        ("chroot", "/guest"), ("cwd", "/"), ("groups", []),
        ("gid", 1001), ("uid", 1000), ("cwd", "/missing"),
    ]
    if not strict:
        expected_steps.append(("cwd", "/fallback"))
    assert steps == expected_steps


@pytest.mark.parametrize("pid_namespace", [False, True])
def test_detached_reports_exec_failure_and_actual_pid(tmp_path, pid_namespace):
    output = tmp_path / "output"
    with open(os.devnull, "rb") as stdin, output.open("wb") as log:
        stdio = dict(stdin_fd=stdin.fileno(), stdout_fd=log.fileno(), stderr_fd=log.fileno())
        with pytest.raises(OSError, match="unavailable-command"):
            chroot.spawn_detached(["/unavailable-command"], fork_for_pid=pid_namespace, **stdio)

        target = tmp_path / "guest-pid"
        command = [sys.executable, "-c", "import os, sys; open(sys.argv[1], 'w').write(str(os.getpid()))", str(target)]
        pid = chroot.spawn_detached(command, fork_for_pid=pid_namespace, **stdio)
    if not pid_namespace:
        os.waitpid(pid, 0)
    until = time.monotonic() + 3
    while time.monotonic() < until:
        if target.exists() and target.read_text() == str(pid):
            break
        time.sleep(0.02)
    assert target.read_text() == str(pid)


@pytest.mark.skipif(sys.platform != "linux", reason="Requires Linux PTYs")
def test_pty_loss_terminates_child_that_ignores_hangup(monkeypatch):
    monkeypatch.setattr(chroot, "_ESCALATE_GRACE_SECS", 0.05)
    ready_r, ready_w = os.pipe()
    master, slave = os.openpty()
    lifetime_r, lifetime_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(ready_r)
            os.close(lifetime_r)
            chroot._setup_child_pty(master, slave)
            signal.signal(signal.SIGHUP, signal.SIG_IGN)
            for fd in (0, 1, 2):
                os.close(fd)
            if os.fork() == 0:
                os.close(ready_w)
                time.sleep(3)
                os._exit(71)
            os.write(ready_w, b"K")
            time.sleep(3)
        finally:
            os._exit(19)
    os.close(ready_w)
    os.close(lifetime_w)
    os.close(slave)
    try:
        assert os.read(ready_r, 1) == b"K"
        assert chroot._pty_relay(master, pid) == 128 + signal.SIGKILL
        readable, _, _ = select.select([lifetime_r], [], [], 0.5)
        assert readable and os.read(lifetime_r, 1) == b""
    finally:
        os.close(ready_r)
        os.close(lifetime_r)


@pytest.mark.parametrize("err", [errno.EPERM, errno.ENOSYS])
def test_refused_requested_no_new_privs_stops_before_guest_identity(monkeypatch, err):
    events = []
    monkeypatch.setattr(chroot, "get_libc", Mock())
    monkeypatch.setattr(chroot.os, "chroot", Mock())
    monkeypatch.setattr(chroot.os, "chdir", Mock())
    monkeypatch.setattr(chroot.os, "setuid", Mock())
    monkeypatch.setattr(chroot, "_join_session_keyring", lambda: events.append("keyring"))
    monkeypatch.setattr(chroot, "libc_prctl", Mock(return_value=-1))
    monkeypatch.setattr(chroot.ctypes, "get_errno", lambda: err)
    monkeypatch.setattr(chroot, "install_guest_filter", Mock())

    with pytest.raises(OSError, match="PR_SET_NO_NEW_PRIVS") as failure:
        chroot.enter_chroot("/fixture", uid=1000, no_new_privs=True)
    assert failure.value.errno == err
    assert events == ["keyring"]
    chroot.install_guest_filter.assert_not_called()
    chroot.os.setuid.assert_not_called()
