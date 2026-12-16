"""Terminal layer for the dashboard: single keys without Enter, ANSI colors, redraw in place.

Replaces [Console]::ReadKey, Write-Host -ForegroundColor and SetCursorPosition. POSIX only (termios).
The dashboard runs on the alternate screen, so the shell's scrollback is untouched when it quits.
"""

from __future__ import annotations

import codecs
import os
import re
import select
import shutil
import sys
import termios
import tty
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, TextIO

# PowerShell console color names -> ANSI SGR codes.
COLORS = {
    "Gray": "37", "DarkGray": "90", "White": "97", "Cyan": "96", "DarkCyan": "36",
    "Red": "91", "Yellow": "93", "Green": "92",
}
_CONTROL_RX = re.compile(r"[\x00-\x1f\x7f-\x9f]")

KEY_SEQUENCES = {
    "\x1b[5~": "PageUp", "\x1b[6~": "PageDown",
    "\x1b[A": "Up", "\x1b[B": "Down", "\x1b[C": "Right", "\x1b[D": "Left",
    "\x1bOA": "Up", "\x1bOB": "Down", "\x1bOC": "Right", "\x1bOD": "Left",
    "\x1b[H": "Home", "\x1bOH": "Home", "\x1b[1~": "Home", "\x1b[7~": "Home",
    "\x1b[F": "End", "\x1bOF": "End", "\x1b[4~": "End", "\x1b[8~": "End",
}
_CSI_RX = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1bO.")
# The start of an escape sequence at the end of a read: the rest is still on its way (slow link, or a read that
# ended mid-sequence). Decoded too early, "\x1b[D" (Left) would become Esc, "[" and "d" (= Remove).
_PARTIAL_ESC_RX = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*|O)?\Z")
ESC_WAIT = 0.05  # how long a trailing escape prefix waits for the rest; a lone Esc key arrives alone
_MAX_READS = 8


def clean(text: object) -> str:
    """Text from a firewall or a hand-edited file must not drive the terminal: control characters removed."""
    return _CONTROL_RX.sub("", str(text))


def fit(text: object, width: int) -> str:
    """Exactly `width` columns: cut with '~' or padded. Port of Fit."""
    if width <= 0:
        return ""
    t = clean(text)
    return t[: max(0, width - 1)] + "~" if len(t) > width else t.ljust(width)


def paint(text: str, color: str) -> str:
    return f"\x1b[{COLORS.get(color, COLORS['Gray'])}m{text}\x1b[0m"


def size() -> tuple[int, int]:
    """Usable (width, height): one column and row less, so the last character never scrolls the screen."""
    cols, rows = shutil.get_terminal_size((120, 30))
    return max(60, cols - 1), max(12, rows - 1)


def decode_keys(data: str) -> list[str]:
    """Splits raw input into keys: escape sequences become names ("PageDown"), others stay characters."""
    keys = []
    i = 0
    while i < len(data):
        if data[i] != "\x1b":
            keys.append(data[i])
            i += 1
            continue
        seq = next((s for s in sorted(KEY_SEQUENCES, key=len, reverse=True) if data.startswith(s, i)), None)
        if seq:
            keys.append(KEY_SEQUENCES[seq])
            i += len(seq)
            continue
        m = _CSI_RX.match(data, i)
        if m:  # unknown sequence: swallowed whole, never seen as letters
            i = m.end()
            continue
        keys.append("Esc")
        i += 1
    return keys


def read_input(fd: int, timeout: float, decoder: codecs.IncrementalDecoder) -> str:
    """What arrived within timeout ("" if nothing). An escape sequence cut off at the end of a read is completed
    first (up to ESC_WAIT per read), so it is never split into Esc plus letters. The incremental decoder keeps a
    UTF-8 character split across reads together."""
    ready, _, _ = select.select([fd], [], [], max(0.0, timeout))
    if not ready:
        return ""
    data = decoder.decode(os.read(fd, 64))
    for _ in range(_MAX_READS):
        if not _PARTIAL_ESC_RX.search(data) or not select.select([fd], [], [], ESC_WAIT)[0]:
            break
        data += decoder.decode(os.read(fd, 64))
    return data


def new_decoder() -> codecs.IncrementalDecoder:
    return codecs.getincrementaldecoder("utf-8")("replace")


class Terminal:
    """Context manager: cbreak mode (keys without Enter, no echo; Ctrl+C still interrupts), hidden cursor,
    alternate screen. `cooked()` switches back to normal line input for the text screens."""

    def __init__(self, fd: int | None = None, out: TextIO = sys.stdout) -> None:
        self.fd = sys.stdin.fileno() if fd is None else fd
        self.out = out
        self._saved: list[Any] | None = None
        self._pending: list[str] = []
        self._decoder = new_decoder()

    def __enter__(self) -> Terminal:
        self._saved = termios.tcgetattr(self.fd)
        self.out.write("\x1b[?1049h")
        self._raw()
        return self

    def __exit__(self, *exc: object) -> None:
        if self._saved is not None:
            termios.tcsetattr(self.fd, termios.TCSADRAIN, self._saved)
        self.out.write("\x1b[?25h\x1b[?1049l")
        self.out.flush()

    def _raw(self) -> None:
        tty.setcbreak(self.fd)
        self.out.write("\x1b[?25l\x1b[2J\x1b[H")
        self.out.flush()

    @contextmanager
    def cooked(self) -> Iterator[None]:
        if self._saved is not None:
            termios.tcsetattr(self.fd, termios.TCSADRAIN, self._saved)
        self.out.write("\x1b[?25h\x1b[2J\x1b[H")
        self.out.flush()
        try:
            yield
        finally:
            termios.tcflush(self.fd, termios.TCIFLUSH)  # keys typed during the screen must not act on the dashboard
            self._pending.clear()
            self._raw()

    def read_key(self, timeout: float) -> str | None:
        """Next key, or None after timeout. Keeps the dashboard redrawing while nothing is pressed."""
        if self._pending:
            return self._pending.pop(0)
        data = read_input(self.fd, timeout, self._decoder)
        if not data:
            return None
        self._pending.extend(decode_keys(data))
        return self._pending.pop(0) if self._pending else None

    def draw(self, lines: list[str]) -> None:
        """Redraws from the top left; each line clears its rest, the area below is cleared."""
        self.out.write("\x1b[H" + "".join(f"{line}\x1b[K\r\n" for line in lines) + "\x1b[J")
        self.out.flush()


@contextmanager
def keys_only(fd: int) -> Iterator[None]:
    """Single keys without echo, and Ctrl+C arrives as the key "\\x03" instead of ending the program: the fleet run
    turns it into a stop on the firewalls and still writes every log entry."""
    if not os.isatty(fd):
        yield
        return
    saved = termios.tcgetattr(fd)
    mode = termios.tcgetattr(fd)
    mode[3] &= ~(termios.ICANON | termios.ECHO | termios.ISIG)
    termios.tcsetattr(fd, termios.TCSADRAIN, mode)
    try:
        yield
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)
        termios.tcflush(fd, termios.TCIFLUSH)  # keys pressed during the run must not answer the next prompt


def read_raw(fd: int, timeout: float) -> list[str]:
    """The keys that arrived within timeout ([] if none), decoded like the dashboard's: an arrow key is "Left",
    never an "Esc" (a stop in the fleet run)."""
    if not os.isatty(fd):
        return []
    return decode_keys(read_input(fd, timeout, new_decoder()))


def flush_input(fd: int) -> None:
    """Typed confirmations: drop buffered keystrokes first, so extra pasted lines cannot answer them."""
    if os.isatty(fd):
        termios.tcflush(fd, termios.TCIFLUSH)
