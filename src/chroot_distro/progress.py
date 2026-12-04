# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Progress bars, spinners and byte counters, all of them optional by construction.

Every drawing function starts by asking `progress_active` (not quiet) and
`message.tty_safe_for_writes`, and returns having written nothing when either
says no. A running spinner checks again before each frame. Labels, units and
status text are escaped before they reach the terminal.
JSON mode uses whole progress records on stderr and skips terminal redraws.

A TTY gets the `[####----] NN%` line, redrawn in place. Anything else gets
throttled whole lines instead, every 10% or every 10 MiB, because a redirected
build or install log is the usual case and a bar redrawn per chunk fills it. The
TTY path still coalesces on `REDRAW_THRESHOLD_BYTES` so a fast copy does not
spend its time in write(2).

`ByteCounter` wraps a file object rather than replacing it, tallying `read` and
`readinto` and delegating everything else, so a tar or HTTP reader can be
measured without knowing it is being measured. `AggregateByteProgress` is the
one bar several download threads share: it holds a lock, and reports speed from
a `_SPEED_WINDOW_SECS` sliding window of samples rather than an average since
the start, which is what makes the figure track a stall.
"""

import contextlib
import itertools
import sys
import threading
import time
import typing
from collections import deque

from chroot_distro.message import (
    C,
    emit_json_diagnostic,
    escape_controls,
    is_quiet,
    json_output_enabled,
    tty_safe_for_writes,
)

REDRAW_THRESHOLD_BYTES = 262144


def fmt_size(n_bytes: int) -> str:
    """Return a human-readable size string (B, KiB, MiB, GiB)."""
    if n_bytes >= 1 << 30:
        return f"{n_bytes / (1 << 30):.1f} GiB"
    if n_bytes >= 1 << 20:
        return f"{n_bytes / (1 << 20):.1f} MiB"
    if n_bytes >= 1 << 10:
        return f"{n_bytes / (1 << 10):.1f} KiB"
    return f"{n_bytes} B"


def _fmt_speed(bps: float) -> str:
    """Return a human-readable speed string (B/s, KiB/s, MiB/s, GiB/s)."""
    if bps >= 1 << 30:
        return f"{bps / (1 << 30):.1f} GiB/s"
    if bps >= 1 << 20:
        return f"{bps / (1 << 20):.1f} MiB/s"
    if bps >= 1 << 10:
        return f"{bps / (1 << 10):.1f} KiB/s"
    return f"{bps:.0f} B/s"


class ByteCounter:
    """File wrapper that tallies bytes flowing through read()/readinto()."""

    def __init__(self, fh):
        self._fh = fh
        self.count = 0

    def read(self, size=-1):
        """Read from the wrapped stream, tallying bytes into ``count``."""
        data = self._fh.read(size)
        self.count += len(data)
        return data

    def readinto(self, buf):
        """Read into *buf*, tallying bytes into ``count``."""
        n = self._fh.readinto(buf)
        self.count += n
        return n

    def __getattr__(self, name):
        return getattr(self._fh, name)


_last_non_tty_pct: dict[tuple[str, str], int] = {}
_last_non_tty_bytes: dict[tuple[str, str], int] = {}


def progress_active() -> bool:
    """Return True when progress output should be written to stderr."""
    return sys.stderr is not None and not is_quiet()


def _tty_progress() -> bool:
    return not json_output_enabled() and sys.stderr.isatty()


def _write_progress(line: str) -> None:
    if not emit_json_diagnostic("progress", line.removesuffix("\n")):
        sys.stderr.write(line)
        sys.stderr.flush()


def draw_bytes_bar(
    done: int,
    total: int = 0,
    *,
    label: str = "",
    noun: str = "processed",
    speed: float = 0.0,
) -> None:
    """Draw a [####----] progress line keyed by byte counts."""
    if not progress_active() or not tty_safe_for_writes():
        return
    pfx = f"{C['BLUE']}[{C['GREEN']}*{C['BLUE']}] {C['CYAN']}"
    head = f"{escape_controls(label)}: " if label else ""
    speed_str = f"  {_fmt_speed(speed)}" if speed > 0 else ""
    if _tty_progress():
        if total:
            pct = min(done * 100 // total, 100)
            bar = "#" * (pct // 5) + "-" * (20 - pct // 5)
            line = f"\r{pfx}{head}[{bar}] {pct:3d}%  {fmt_size(done)} / {fmt_size(total)}{speed_str}\033[K{C['RST']}"
        else:
            line = f"\r{pfx}{head}{fmt_size(done)} {escape_controls(noun)}...{speed_str}\033[K{C['RST']}"
        _write_progress(line)
    else:
        key = (label, noun)
        action = escape_controls(noun.capitalize())
        if total:
            pct = min(done * 100 // total, 100)
            last_pct = _last_non_tty_pct.get(key)
            if last_pct is None or done == 0 or done == total or (pct - last_pct) >= 10:
                _last_non_tty_pct[key] = pct
                line = f"{pfx}{head}{action} {fmt_size(done)} / {fmt_size(total)}{C['RST']}\n"
                _write_progress(line)
            if done == total:
                _last_non_tty_pct.pop(key, None)
        else:
            last_bytes = _last_non_tty_bytes.get(key)
            if last_bytes is None or done == 0 or (done - last_bytes) >= 10485760:
                _last_non_tty_bytes[key] = done
                line = f"{pfx}{head}{action} {fmt_size(done)}{C['RST']}\n"
                _write_progress(line)


def draw_count_bar(
    done: int,
    total: int,
    *,
    label: str = "",
    unit: str = "files",
) -> None:
    """Draw a [####----] progress line keyed by item count rather than bytes."""
    if not progress_active() or not tty_safe_for_writes():
        return
    pfx = f"{C['BLUE']}[{C['GREEN']}*{C['BLUE']}] {C['CYAN']}"
    head = f"{escape_controls(label)}: " if label else ""
    shown_unit = escape_controls(unit)
    if _tty_progress():
        pct = (done * 100 // total) if total else 100
        bar = "#" * (pct // 5) + "-" * (20 - pct // 5)
        line = f"\r{pfx}{head}[{bar}] {pct:3d}%  {done} / {total} {shown_unit}\033[K{C['RST']}"
        _write_progress(line)
    else:
        key = (label, unit)
        pct = (done * 100 // total) if total else 100
        last_pct = _last_non_tty_pct.get(key)
        if last_pct is None or done == 0 or done == total or (pct - last_pct) >= 10:
            _last_non_tty_pct[key] = pct
            line = f"{pfx}{head}Processed {done} / {total} {shown_unit}{C['RST']}\n"
            _write_progress(line)
        if done == total:
            _last_non_tty_pct.pop(key, None)


def clear_bar() -> None:
    """Erase the current progress line. No-op when output is inactive."""
    if not progress_active() or not tty_safe_for_writes():
        return
    if _tty_progress():
        sys.stderr.write("\r\033[K")
        sys.stderr.flush()


@contextlib.contextmanager
def loading_line(
    initial: str = "Loading...",
) -> typing.Iterator[typing.Callable[[str], None]]:
    """Show an animated status line on stderr until the context exits.

    Yields an ``update(text)`` callable to change the message (for example
    per-container progress during ``list``).
    """
    if not progress_active() or not tty_safe_for_writes():

        def _noop(_text: str) -> None:
            return

        yield _noop
        return

    pfx = f"{C['BLUE']}[{C['GREEN']}*{C['BLUE']}] {C['CYAN']}"

    if not _tty_progress():
        _write_progress(f"{pfx}{escape_controls(initial)}{C['RST']}\n")

        last_text = initial

        def _update_non_tty(text: str) -> None:
            nonlocal last_text
            if text != last_text:
                _write_progress(f"{pfx}{escape_controls(text)}{C['RST']}\n")
                last_text = text

        yield _update_non_tty
        return

    state = {"text": escape_controls(initial)}
    stop = threading.Event()

    def _spin() -> None:
        for frame in itertools.cycle("|/-\\"):
            if stop.wait(0.08):
                break
            if not progress_active() or not tty_safe_for_writes():
                continue
            line = f"\r{pfx}{frame} {state['text']}\033[K{C['RST']}"
            sys.stderr.write(line)
            sys.stderr.flush()

    thread = threading.Thread(target=_spin, daemon=True)
    thread.start()

    def _update_tty(text: str) -> None:
        state["text"] = escape_controls(text)

    try:
        yield _update_tty
    finally:
        stop.set()
        thread.join(timeout=1.0)
        clear_bar()


_SPEED_WINDOW_SECS = 3.0


class AggregateByteProgress:
    """Thread-safe byte counter that drives one shared progress bar.

    Tracks download speed over a 3-second sliding window of
    ``(timestamp, cumulative_bytes)`` samples.
    """

    def __init__(self, total: int = 0, *, label: str = "") -> None:
        self._lock = threading.Lock()
        self._done = 0
        self._total = total
        self._label = label
        self._last_shown = 0
        self._samples: deque[tuple[float, int]] = deque()
        draw_bytes_bar(0, total, label=label, noun="downloaded")

    def add(self, nbytes: int) -> None:
        """Add *nbytes* to the running total, redrawing the bar when due."""
        with self._lock:
            self._done += nbytes
            now = time.monotonic()
            self._samples.append((now, self._done))
            cutoff = now - _SPEED_WINDOW_SECS
            while self._samples and self._samples[0][0] < cutoff:
                self._samples.popleft()
            speed = self._speed_locked()
            if self._done == self._total or self._done - self._last_shown >= REDRAW_THRESHOLD_BYTES:
                self._last_shown = self._done
                draw_bytes_bar(
                    self._done,
                    self._total,
                    label=self._label,
                    noun="downloaded",
                    speed=speed,
                )

    def _speed_locked(self) -> float:
        """Return current speed in bytes/sec from the sliding window.

        Must be called while holding ``self._lock``.
        """
        if len(self._samples) < 2:
            return 0.0
        oldest_t, oldest_b = self._samples[0]
        newest_t, newest_b = self._samples[-1]
        dt = newest_t - oldest_t
        if dt <= 0:
            return 0.0
        return (newest_b - oldest_b) / dt

    def speed(self) -> float:
        """Return current download speed in bytes/sec (thread-safe)."""
        with self._lock:
            return self._speed_locked()

    def clear(self) -> None:
        """Erase the progress line."""
        clear_bar()
