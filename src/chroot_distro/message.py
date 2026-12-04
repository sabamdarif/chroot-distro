# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Every user-facing line this program writes, and the rules they all follow.

Human diagnostics go to stderr, so stdout stays the command's own output and
remains parseable when a caller pipes it. Diagnostic writes are gated on
`tty_safe_for_writes`, which answers False while another process holds stderr's
TTY for interactive input: `termios.tcgetattr` with ECHO or ICANON cleared is a
password prompt or a full-screen UI, and a progress bar drawn over one loses the
prompt. `termios` is imported behind a guard because the test suite runs where
there is none.

`emit_json` writes the command's result or error document to stdout without the
TTY gate. Each document carries `JSON_SCHEMA_VERSION`.

`CD_JSON=1` also encodes CLI diagnostics as JSON lines on stderr. Callers keep
using their original descriptors for guest and archive streams.

Colours are resolved once at import (`C`) using a TTY check and `CD_FORCE_NO_COLORS`.
`log_info` goes silent under quiet mode. Warnings and errors stay visible and
escape their text before adding colour. `msg` accepts formatted text and clears a
partial progress line first, since `progress.py` leaves the cursor mid-line.

`quote_path` is the escaping boundary for text this program did not choose, and
its own docstring says what it defends against. Pass the untrusted name through
it, never the assembled message: the colour codes above are control characters by
definition. `stdout_output` marks missing stdout and closed stdout pipes so
dispatch can distinguish them from failures elsewhere in a command.
"""

import json
import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, TextIO

termios: Any
try:
    import termios
except ImportError:
    termios = None


_RST = "\033[0m"
_BOLD = "\033[1m"
_ITALIC = "\033[3m"
_UNDERLINE = "\033[4m"
_RED = "\033[31m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_BLUE = "\033[34m"
_MAGENTA = "\033[35m"
_CYAN = "\033[36m"
_WHITE = "\033[37m"

_COLORS = {
    "RST": _RST,
    "RED": _RST + _RED,
    "BRED": _RST + _BOLD + _RED,
    "IRED": _RST + _ITALIC + _RED,
    "URED": _RST + _UNDERLINE + _RED,
    "UBRED": _RST + _UNDERLINE + _BOLD + _RED,
    "GREEN": _RST + _GREEN,
    "BGREEN": _RST + _BOLD + _GREEN,
    "IGREEN": _RST + _ITALIC + _GREEN,
    "UGREEN": _RST + _UNDERLINE + _GREEN,
    "UBGREEN": _RST + _UNDERLINE + _BOLD + _GREEN,
    "YELLOW": _RST + _YELLOW,
    "BYELLOW": _RST + _BOLD + _YELLOW,
    "IYELLOW": _RST + _ITALIC + _YELLOW,
    "UYELLOW": _RST + _UNDERLINE + _YELLOW,
    "UBYELLOW": _RST + _UNDERLINE + _BOLD + _YELLOW,
    "BLUE": _RST + _BLUE,
    "BBLUE": _RST + _BOLD + _BLUE,
    "IBLUE": _RST + _ITALIC + _BLUE,
    "UBLUE": _RST + _UNDERLINE + _BLUE,
    "UBBLUE": _RST + _UNDERLINE + _BOLD + _BLUE,
    "MAGENTA": _RST + _MAGENTA,
    "BMAGENTA": _RST + _BOLD + _MAGENTA,
    "IMAGENTA": _RST + _ITALIC + _MAGENTA,
    "UMAGENTA": _RST + _UNDERLINE + _MAGENTA,
    "UBMAGENTA": _RST + _UNDERLINE + _BOLD + _MAGENTA,
    "CYAN": _RST + _CYAN,
    "BCYAN": _RST + _BOLD + _CYAN,
    "ICYAN": _RST + _ITALIC + _CYAN,
    "UCYAN": _RST + _UNDERLINE + _CYAN,
    "UBCYAN": _RST + _UNDERLINE + _BOLD + _CYAN,
    "WHITE": _RST + _WHITE,
    "BWHITE": _RST + _BOLD + _WHITE,
    "IWHITE": _RST + _ITALIC + _WHITE,
    "UWHITE": _RST + _UNDERLINE + _WHITE,
    "UBWHITE": _RST + _UNDERLINE + _BOLD + _WHITE,
}
_EMPTY = dict.fromkeys(_COLORS, "")


def json_output_enabled() -> bool:
    """Return whether CLI output should use JSON."""
    return os.environ.get("CD_JSON") == "1"


def _init_colors() -> dict:
    if sys.stderr and sys.stderr.isatty() and not (json_output_enabled() or os.environ.get("CD_FORCE_NO_COLORS")):
        return _COLORS
    return _EMPTY


C = _init_colors()


def tty_safe_for_writes(stream: TextIO | None = None) -> bool:
    """Return False when stderr's TTY is currently being used by another
    process for interactive input (a password prompt or a full-screen
    curses UI). Return True otherwise.
    """
    if termios is None:
        return True
    try:
        fd = (sys.stderr if stream is None else stream).fileno()
    except (AttributeError, OSError, ValueError):
        return True
    try:
        if not os.isatty(fd):
            return True
    except OSError:
        return True
    try:
        attrs = termios.tcgetattr(fd)
    except (OSError, termios.error):
        return True
    lflag = attrs[3]
    return bool(lflag & termios.ECHO) and bool(lflag & termios.ICANON)


_quiet = False


def set_quiet(enabled: bool) -> None:
    """Enable or disable quiet mode for the rest of the process."""
    global _quiet  # noqa: PLW0603
    _quiet = bool(enabled)


def is_quiet() -> bool:
    """Return True when quiet mode has been enabled for this process."""
    return _quiet


JSON_SCHEMA_VERSION = 1
"""Bumped when a `--json` key is renamed, removed or changes type.

Adding a key is not a bump: a consumer ignores keys it does not know.
"""


class StdoutError(Exception):
    """Stdout was missing or its pipe closed during a write or flush."""

    def __init__(self, stream: TextIO | None) -> None:
        self.stream = stream
        super().__init__("stdout is unavailable" if stream is None else "stdout pipe closed")


@contextmanager
def stdout_output() -> Iterator[TextIO]:
    """Yield stdout and mark failures from writing or flushing it."""
    stream = sys.stdout
    if stream is None:
        raise StdoutError(None)
    try:
        yield stream
    except BrokenPipeError as exc:
        raise StdoutError(stream) from exc


def print_version() -> None:
    """Write the version without loading package metadata before it is needed."""
    from chroot_distro.constants import PROGRAM_NAME, PROGRAM_VERSION

    if json_output_enabled():
        emit_json("version", {"program": PROGRAM_NAME, "version": PROGRAM_VERSION})
        return

    with stdout_output() as stream:
        print(f"{PROGRAM_NAME} {PROGRAM_VERSION}", file=stream)


def emit_json(command: str, payload: dict) -> None:
    """Write one `--json` document to stdout.

    The envelope is built here rather than by each command, so every document
    carries `schema` and `command`, including the error ones.
    """
    document = {"schema": JSON_SCHEMA_VERSION, "command": command, **payload}
    line = json.dumps(document, sort_keys=True) + "\n"
    with stdout_output() as stream:
        stream.write(line)
        stream.flush()


def emit_json_error(command: str, text: str) -> None:
    """Write an error document to stdout, for a command running under --json."""
    emit_json(command, {"error": text})


def report_cli_error(text: str, json_command: str | None = None) -> None:
    """Report the error on stderr even if its JSON document cannot be written."""
    try:
        if json_command is not None:
            emit_json_error(json_command, text)
    finally:
        msg()
        crit_error(text)


def format_json_diagnostic(level: str, message: str) -> str:
    """Encode one stderr record without its line ending."""
    return json.dumps({"schema": JSON_SCHEMA_VERSION, "level": level, "message": message})


def emit_json_diagnostic(level: str, text: str) -> bool:
    """Handle a diagnostic in JSON mode and tell the caller whether to render text."""
    if not json_output_enabled():
        return False
    if sys.stderr is not None and tty_safe_for_writes():
        sys.stderr.write(format_json_diagnostic(level, text) + "\n")
        sys.stderr.flush()
    return True


@contextmanager
def json_logging() -> Iterator[None]:
    """Route package warnings from the standard logging module through JSON output."""
    if not json_output_enabled() or sys.stderr is None:
        yield
        return

    import logging

    class _JsonFormatter(logging.Formatter):
        def format(self, record: logging.LogRecord) -> str:
            return format_json_diagnostic(record.levelname.lower(), record.getMessage())

    logger = logging.getLogger("chroot_distro")
    handler = logging.StreamHandler()
    handler.setFormatter(_JsonFormatter())
    handler.addFilter(lambda _record: tty_safe_for_writes())
    propagate = logger.propagate
    logger.addHandler(handler)
    logger.propagate = False
    try:
        yield
    finally:
        logger.propagate = propagate
        logger.removeHandler(handler)


def msg(*args):
    """Print *args* to stderr after clearing any partial progress line."""
    if json_output_enabled():
        if args:
            emit_json_diagnostic("text", " ".join(map(str, args)))
        return
    if not tty_safe_for_writes():
        return
    if sys.stderr.isatty():
        sys.stderr.write("\r\033[K")
        sys.stderr.flush()
    print(*args, file=sys.stderr)


def log_info(text: str) -> None:
    """Emit a `[*] text` info line. No-op under --quiet."""
    if _quiet or emit_json_diagnostic("info", text):
        return
    msg(f"{C['BLUE']}[{C['GREEN']}*{C['BLUE']}] {C['CYAN']}{text}{C['RST']}")


def log_error(text: str) -> None:
    """Emit a `[!] text` error line. Always shown, even under --quiet."""
    if not emit_json_diagnostic("error", text):
        msg(f"{C['BLUE']}[{C['RED']}!{C['BLUE']}] {C['CYAN']}{escape_controls(text)}{C['RST']}")


def warn(text: str) -> None:
    """Emit a 'Warning: text' line in yellow."""
    if not emit_json_diagnostic("warning", text):
        msg(f"{C['BYELLOW']}Warning: {C['YELLOW']}{escape_controls(text)}{C['RST']}")


def crit_error(text: str) -> None:
    """Emit an 'Error: text' line in red."""
    if not emit_json_diagnostic("error", text):
        msg(f"{C['BRED']}Error: {C['RED']}{escape_controls(text)}{C['RST']}")


_CONTROL_ESCAPES = {
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
    "\x1b": "\\e",
}


def escape_controls(text: str) -> str:
    """Escape nonprintable characters in a plain diagnostic line."""
    if text.isprintable():
        return text
    return "".join(ch if ch.isprintable() else _CONTROL_ESCAPES.get(ch, ascii(ch)[1:-1]) for ch in text)


def quote_path(text: str) -> str:
    """Escape backslashes and nonprintable characters in an untrusted path.

    A guest can put terminal controls and bidi overrides in a name. Escape
    literal backslashes so readers can distinguish an escape from a name that
    spells it out.
    """
    return escape_controls(text.replace("\\", "\\\\"))
