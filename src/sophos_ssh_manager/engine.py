"""SSH session engine: one ssh process per session, an expect loop over its output, Sophos console navigation.

Port of Open-SshSession, Send-SshLine, Read-SshError, Wait-SshOutput, Enter-SshMenu, Enter-AdvancedShell,
Exit-SshMenus, Read-SshExitError, Stop-SshSession and Read-MenuHeader. Shared by the check worker and the
fleet command. POSIX: select() on the pipes, ssh in its own process group.
"""

from __future__ import annotations

import codecs
import os
import re
import select
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .native import kill_group, spawn

MENU_RX = r"Select Menu Number\s*\[\s*\d+\s*-\s*\d+\s*\]\s*:"
NO_MENU = ("Logged in, but the Sophos main menu did not appear - user is not admin, or a firmware update changed "
           "the menu.")
NO_SHELL = ("Key login OK, but Advanced Shell not reached - user is not admin, or a firmware update changed the "
            "menu.")
# ANSI sequences and every other control character except TAB/LF (incl. C1): firewall output must not drive
# this terminal (OSC 52 would write the clipboard). Stripping ESC itself also covers chunk-split sequences.
_ANSI_RX = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][0-9A-Za-z]|\x1b[=>]|[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_MAX_STDERR = 65536

_live_lock = threading.Lock()
_live: set[subprocess.Popen[bytes]] = set()


def kill_all_sessions() -> None:
    """Ends every ssh (and scp) this process started, e.g. on quit or SIGHUP (terminal closed)."""
    with _live_lock:
        procs = list(_live)
        _live.clear()
    for proc in procs:
        kill_group(proc)


def _start(exe: str, args: Sequence[str], env: Mapping[str, str | None] | None,
           **popen: Any) -> subprocess.Popen[bytes]:
    proc = spawn(exe, args, env, **popen)
    with _live_lock:
        _live.add(proc)
    return proc


def end_process(proc: subprocess.Popen[bytes]) -> None:
    """Kills the process group if it still runs, closes the pipes and forgets it."""
    kill_group(proc)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    for f in (proc.stdin, proc.stdout, proc.stderr):
        try:
            if f:
                f.close()
        except OSError:
            pass
    with _live_lock:
        _live.discard(proc)


def start_helper(exe: str, args: Sequence[str], env: Mapping[str, str | None] | None = None) -> subprocess.Popen[bytes]:
    """A non-interactive helper (scp of a fleet download), ended by kill_all_sessions like a session; its ssh child
    goes with it. umask 077: scp creates the local file with the remote mode."""
    return _start(exe, args, env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                  umask=0o077)


class SshSession:
    def __init__(
        self,
        exe: str,
        args: Sequence[str],
        env: Mapping[str, str | None] | None = None,
        max_text: int = 65536,
        on_text: Callable[[str], None] | None = None,
    ) -> None:
        """on_text: called with the whole cleaned output after each read (the fleet command's live table)."""
        # Own process group: on timeout or quit, ssh and its askpass child go together.
        self.proc = _start(exe, args, env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        # Not assert: python -O would drop it.
        if self.proc.stdin is None or self.proc.stdout is None or self.proc.stderr is None:
            self.close()
            raise RuntimeError("ssh pipes missing")
        self._stdin, self._out_fd, self._err_fd = self.proc.stdin, self.proc.stdout.fileno(), self.proc.stderr.fileno()
        self._dec = codecs.getincrementaldecoder("utf-8")("replace")
        self.max_text = max_text
        self.on_text = on_text
        self.last_rx = time.monotonic()
        self.text = ""
        self.pos = 0
        self.eof = False
        self.cut = False
        self._err = bytearray()
        self._err_eof = False

    # --- output ---

    def _pump(self, wait: float) -> None:
        """Reads what is available on stdout/stderr, waiting at most `wait` seconds for something."""
        fds = [fd for fd, done in ((self._out_fd, self.eof), (self._err_fd, self._err_eof)) if not done]
        if not fds:
            time.sleep(max(0.0, wait))
            return
        ready, _, _ = select.select(fds, [], [], max(0.0, wait))
        for fd in ready:
            if fd == self._err_fd:
                # Capped: a hostile server can send stderr data. Past the cap the step times out.
                if len(self._err) >= _MAX_STDERR:
                    self._err_eof = True
                    continue
                chunk = os.read(fd, 4096)
                if chunk:
                    self._err += chunk
                else:
                    self._err_eof = True
            else:
                chunk = os.read(fd, 4096)
                if not chunk:
                    self.eof = True
                    continue
                self.text += _ANSI_RX.sub("", self._dec.decode(chunk))
                self.last_rx = time.monotonic()
                if self.on_text:
                    self.on_text(self.text)
                if len(self.text) > self.max_text:  # flood protection
                    self.eof = self.cut = True

    def wait_for(self, pattern: str, timeout: float) -> re.Match[str] | None:
        """Reads until pattern matches after the last match, EOF or timeout. Returns the match or None."""
        rx = re.compile(pattern)
        until = time.monotonic() + timeout
        while True:
            # Search the unread rest as its own string, so ^ and \A anchor there (like the Windows edition).
            m = rx.search(self.text[self.pos :])
            if m:
                self.pos += m.end()
                return m
            left = until - time.monotonic()
            if self.eof or left <= 0:
                return None
            self._pump(min(left, 0.25))

    def send_line(self, line: str) -> None:
        self.send_raw(line + "\r")

    def send_raw(self, text: str) -> None:
        """Keys as typed: " " pages a "--More--", "\x03" reaches the remote terminal as Ctrl+C."""
        try:
            self._stdin.write(text.encode("utf-8"))
            self._stdin.flush()
        except (BrokenPipeError, ValueError, OSError):
            self.eof = True

    def exited(self, wait: float = 0.0) -> bool:
        if wait:
            try:
                self.proc.wait(timeout=wait)
            except subprocess.TimeoutExpired:
                return False
        return self.proc.poll() is not None

    # --- end ---

    def kill(self) -> None:
        """Ends this session only (force stop); its worker then sees a closed session."""
        kill_group(self.proc)

    def exit_error(self) -> str:
        """stderr of a session that ended (or is ended now)."""
        self.kill()
        until = time.monotonic() + 2.0
        while not self._err_eof and time.monotonic() < until:
            self._pump(until - time.monotonic())
        return self._err.decode("utf-8", "replace")

    def close(self) -> None:
        end_process(self.proc)

    def __enter__(self) -> SshSession:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


# --- Sophos console navigation ---

def to_title(value: str) -> str:
    return value[:1].upper() + value[1:].lower()


_HEADER_RX = {
    "ha_node": r"HA node name\s*:\s*([\w.\-]{1,32})\s*$",
    "ha_state": r"Current status\s*:\s*\w+\s*\((\w+)\)",
    "firmware": r"Sophos Firmware Version\s*:?\s*(SFOS [\w.\- ]{1,40}?)\s*$",
    "model": r"Model(?:\s*:\s*|\s+)([\w\-]{1,32})\s*$",
    "serial": r"Serial(?:\s*(?:Number|No\.?))?(?:\s*:\s*|\s+)([A-Za-z0-9\-]{4,40})\s*$",
    "hostname": r"Host\s*name(?:\s*:\s*|\s+)([\w.\-]{1,64})\s*$",
}


def read_menu_header(text: str) -> dict[str, str]:
    """Device identity from the main menu header (fields absent on some firmware). Only what matches."""
    found = {}
    for key, rx in _HEADER_RX.items():
        m = re.search(rf"^\s*{rx}", text, re.IGNORECASE | re.MULTILINE | re.ASCII)
        if m:
            found[key] = m.group(1).strip()
    if "ha_state" in found:
        found["ha_state"] = to_title(found["ha_state"])
    return found


def enter_menu(s: SshSession, timeout: float) -> str | None:
    """Login -> Sophos main menu (tolerates a "press Enter" banner). Returns the text so far, None if not reached."""
    for _ in range(3):
        hit = s.wait_for(rf"({MENU_RX})|(?i:press\s+\S*\s*enter)", timeout * 2)
        if not hit:
            break
        if hit.group(1):
            return s.text[: s.pos]
        s.send_line("")
    return None


def enter_advanced_shell(s: SshSession, main_text: str, timeout: float) -> bool:
    """Menu numbers are parsed, never guessed: on a changed menu a guess could land on factory reset & co."""
    dm = re.findall(r"(\d+)\.\s*Device Management", main_text, re.ASCII)
    if not dm:
        return False
    mark = s.pos
    s.send_line(dm[-1])
    if not s.wait_for(MENU_RX, timeout):
        return False
    adv = re.search(r"(\d+)\.\s*Advanced Shell", s.text[mark : s.pos], re.ASCII)
    if not adv:
        return False
    s.send_line(adv.group(1))
    return s.wait_for(r"[#$]\s*$", timeout) is not None


def exit_menus(s: SshSession, menu_levels: int) -> None:
    """Leave cleanly: 'exit' leaves the shell / console, each '0' goes one menu level up (the last one quits)."""
    s.send_line("exit")
    for _ in range(menu_levels):
        s.wait_for(MENU_RX, 2.0)
        s.send_line("0")
    s.exited(2.0)
