"""Fleet command core (EXPERIMENTAL): one command on many firewalls. The only part of the tool that sends
commands which can change a firewall; the screen (fleetui) sends them only after the user types RUN.

Port of SophosFleetExec.ps1 without its UI: exec worker, critical command rules, run state and response
summary, per-firewall logs and fleet-runs.log. Scheduled jobs: jobs.
"""

from __future__ import annotations

import getpass
import os
import re
import socket
import time
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from . import __version__
from .engine import NO_MENU, NO_SHELL, SshSession, enter_advanced_shell, enter_menu, exit_menus, read_menu_header
from .fsguard import init_private_dir
from .native import last_line
from .store import Firewall, format_host_port

MAX_OUTPUT = 1_048_576  # per firewall
MAX_ANSWERS = 3
MODES = {"shell": "Advanced Shell", "console": "Device Console"}  # schedulable modes
LABELS = {**MODES, "download": "Download"}
_SILENCE = 3.0  # a command that waits for input is detected after this much silence

# Accident guard, not a security boundary: a match only demands a second, typed confirmation.
# False positives (e.g. "cat reboot.log") cost one extra prompt, which is the cheaper mistake.
CRITICAL_RULES: list[tuple[tuple[str, ...], str, str]] = [
    # power / runlevel
    (("shell", "console"), "reboot / shutdown / power off", r"\b(reboot|shutdown|halt|poweroff|restart)\b"),
    (("shell",), "runlevel change (init / telinit)", r"\b(tel)?init\s+[0-6sS]\b"),
    (("shell",), "systemctl power / state change",
     r"\bsystemctl\s+(\S+\s+)*(reboot|poweroff|halt|kexec|suspend|hibernate|emergency|rescue|isolate|default)\b"),
    (("shell",), "kernel SysRq trigger", r"sysrq"),
    # services / processes (SFOS: "service <name>:stop -ds nosync", opcode)
    (("shell",), "stop / restart / disable services",
     r"\bservice\s+\S+(\s+|:)(stop|restart|start|reload|disable)\b"
     r"|\bsystemctl\s+(\S+\s+)*(stop|restart|start|reload|disable|mask|kill)\b"),
    (("shell",), "SFOS opcode (configuration / service operation)", r"\bopcode\b"),
    (("shell",), "kill processes", r"\b(kill|killall|pkill|killall5)\b"),
    # files / disks
    (("shell",), "delete files (rm, rmdir, find -delete, shred, unlink)",
     r"\b(rm|rmdir|shred|unlink)\b|\bfind\b.*\s-delete\b"),
    (("shell",), "disk / filesystem write (dd, mkfs, fdisk, parted, wipefs, mount)",
     r"\bdd\b.*\bof="
     r"|\b(mkfs(\.\w+)?|mke2fs|fdisk|sfdisk|gdisk|parted|wipefs|mkswap|swapoff|e2fsck|fsck(\.\w+)?|umount)\b"
     r"|\bmount\b.*(\bremount\b|\s-o\b)"),
    (("shell",), "overwrite device or system file (> /dev, /etc, /boot ...)",
     r">\s*/(dev/(sd|hd|nvme|mmc|vd|xvd|md|mapper)|etc/|boot/|bin/|sbin/|lib|usr/|var/)"),
    (("shell",), "move / truncate system files",
     r"\bmv\b.*\s/(etc|boot|bin|sbin|lib\w*|usr|var|conf|content)\b|\btruncate\b"),
    (("shell",), "recursive permission / owner change", r"\bch(mod|own|grp|attr)\s+(\S+\s+)*-\S*R"),
    (("shell",), "fork bomb", r":\s*\(\s*\)\s*\{"),
    # network / firewall rules; flags case-sensitive: -n / -L are read-only
    (("shell",), "flush / change packet filter rules",
     r"\b(ip6?tables|ebtables|arptables)\b.*\s-(?-i:[FXPDZAIRN])\b|\b(ip6?tables-restore|nft)\b"),
    (("shell",), "take interface down / change routes or addresses",
     r"\b(ifdown|ifconfig\b.*\bdown)\b"
     r"|\bip\s+(-\S+\s+)*(link|addr|address|route|rule|neigh)\s+(\S+\s+)*(set|del|delete|flush|add|replace|change)\b"
     r"|\broute\s+(add|del)\b"),
    # accounts / scheduler / packages
    (("shell",), "change accounts or passwords",
     r"\b(passwd|chpasswd|usermod|userdel|useradd|groupdel|deluser|adduser)\b"),
    (("shell",), "change crontab", r"\bcrontab\s+(-\S*[re]|(?!-)\S+\s*$)"),
    (("shell",), "install / remove packages or firmware",
     r"\b(opkg|rpm|dpkg|apt(-get)?|yum|dnf)\b\s+(\S+\s+)*(remove|erase|purge|install|upgrade|-e|-i|-U)\b"),
]
CRITICAL_LIMIT = ("It is a text pattern check, no safety guarantee: commands hidden in a script, a variable or "
                  "encoded text are not seen.")
_CRITICAL = [(modes, why, re.compile(rx, re.IGNORECASE)) for modes, why, rx in CRITICAL_RULES]
_ASK_RX = re.compile(r"(\(y/n\)|\[y/n\]|\(yes/no\)|\[yes/no\]|\by/n\b\s*[:?]?|\?|password\s*:)\s*$", re.IGNORECASE)
_MORE_RX = re.compile(r"(?m)^\s*-+\s*More\s*-+\s*")
_PRINTABLE_RX = re.compile(r"[\x20-\x7e]{1,1000}", re.ASCII)


def critical_matches(mode: str, command: str) -> list[str]:
    """One line per matching rule: "<why>  (matched: '<text>')"."""
    out = []
    for modes, why, rx in _CRITICAL:
        if mode in modes:
            m = rx.search(command)
            if m:
                out.append(f"{why}  (matched: '{m.group(0).strip()}')")
    return out


def is_command_text(command: str) -> bool:
    """Printable ASCII only: a fullwidth "reboot" or an en dash in "iptables -F" could slip past the critical
    check, which sees the Unicode text, while the firewall shell would read it differently."""
    return _PRINTABLE_RX.fullmatch(command) is not None


def shell_command(command: str) -> str:
    """The command as it goes before the end marker: trailing ";" dropped (" ; ;" is a syntax error), except an
    escaped one ("find ... -exec ... \\;" needs it)."""
    return re.sub(r"(?<!\\)(;\s*)+\Z", "", command.strip()).rstrip()


# Unquoted, these end a word, so a "#" right after one starts a comment.
_WORD_END = " \t;&|()<>"


def shell_end_problem(command: str) -> str | None:
    """Why the end marker appended to this Advanced Shell command would never run, or None. Without the marker
    the run waits for the command timeout and ends as TIMEOUT with no exit code. A small sh lexer: quotes,
    backslash escapes and comments; not a full parser (here-documents, open "do ... done" are not caught). It errs
    on the side of rejecting: a "#" inside backticks counts as a comment."""
    c = shell_command(command)
    if not c:
        return 'It has no command, only ";", which the shell would read as a syntax error.'
    quote, prev, i = "", " ", 0
    while i < len(c):
        ch = c[i]
        if quote:
            if ch == "\\" and quote == '"':
                prev, i = c[i + 1 : i + 2], i + 2
                continue
            if ch == quote:
                quote = ""
        elif ch == "\\":
            if i == len(c) - 1:
                return "It ends with a backslash, which would change how the shell reads the end marker."
            prev, i = c[i + 1], i + 2
            continue
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and prev in _WORD_END:
            return "It contains a shell comment (#), which would also comment out the end marker. Remove the comment."
        prev, i = ch, i + 1
    if quote:
        return f"It has an unclosed {quote} quote, so the shell would wait for more input."
    if c.endswith("|"):
        return "It ends with | or ||, so the shell would wait for the rest of the command."
    # "false && ; echo marker" is a syntax error, and "false && echo marker" (what the run sends after a "&") runs
    # the marker only if the command succeeds: a failing command would end as TIMEOUT.
    if c.endswith("&&"):
        return "It ends with &&, so the end marker would run only if the command succeeds. Remove the &&."
    return None


@dataclass
class Live:
    """Shared between a worker and the run screen. The screen sets stop (Ctrl+C to the firewall, keep the output)
    and kill (drop the session)."""

    state: str = ""
    start: float | None = None
    text: str = ""
    mark: int = -1  # output position where the command was sent; -1 = not sent
    frozen: bool = False
    tail: str = ""  # set by workers without a command output (download progress), shown instead of the output
    stop: bool = False
    kill: bool = False
    session: SshSession | None = None


@dataclass
class ExecResult:
    # OK (prompt came back), CLOSED (firewall ended the session, e.g. reboot), PROMPT (asks for input, never
    # answered), TIMEOUT, STOPPED (by the user), NOTRUN (stopped before the command was sent), FAIL
    status: str = "FAIL"
    rc: int | None = None
    output: str = ""
    reason: str = ""
    ms: int = 0
    prompt: str | None = None
    answered: list[str] = field(default_factory=list)
    clean: bool = False  # interrupted with Ctrl+C and the output is complete
    header: dict[str, str] = field(default_factory=dict)
    # Download only: the saved file, and a temporary copy on the firewall that could not be deleted.
    file: str | None = None
    size: int | None = None
    sha256: str | None = None
    leftover: str | None = None


def remove_echo(text: str, sent: str) -> str:
    """Drops the terminal echo of the sent line (the TTY may wrap it over several lines) and "--More--" marks."""
    lines = text.split("\n")
    want = re.sub(r"\s", "", sent)
    acc, i = "", 0
    while i < len(lines) and len(acc) < len(want):
        nxt = acc + re.sub(r"\s", "", lines[i])
        if not want.startswith(nxt):
            break
        acc, i = nxt, i + 1
    if len(acc) < len(want):
        i = 0  # echo not recognized: keep everything
    t = "\n".join(lines[i:])
    return re.sub(r"^\s*\n", "", _MORE_RX.sub("", t)).rstrip()


def run_state(r: ExecResult) -> str:
    if r.status == "STOPPED":
        return "STOPPED"
    if r.status == "NOTRUN":
        return "NOT RUN"
    if r.status == "CLOSED" or (r.status == "OK" and not r.rc):
        return "OK"
    # Cut off cleanly (ping, top): output is complete, so not a failure. A non-zero exit code
    # (ping with no replies) or a command that ignored Ctrl+C still is.
    if r.status == "TIMEOUT" and r.clean and not r.rc:
        return "TIMEOUT"
    return "FAILED"


def run_color(run: str) -> str:
    return {"OK": "Green", "STOPPED": "Yellow", "TIMEOUT": "Yellow", "NOT RUN": "DarkYellow"}.get(run, "Red")


def response_summary(r: ExecResult) -> str:
    """One line for the RESPONSE column: first output line, or why there is none."""
    lines = [line for line in r.output.split("\n") if line.strip()]
    if lines:
        first = re.sub(r"\s+", " ", lines[0].strip()) + (f"  (+{len(lines) - 1} lines)" if len(lines) > 1 else "")
        last = re.sub(r"\s+", " ", lines[-1].strip())  # interrupted commands: the last line is the useful one
    else:
        first = last = "(no response)"
    if r.status == "OK":
        s = f"rc={r.rc}: {first}" if r.rc else first
    elif r.status == "CLOSED":
        s = (f"{first} - session closed by firewall" if lines
             else "(no response - session closed by firewall, e.g. reboot)")
    elif r.status == "PROMPT":
        s = f"asks for input, not answered: {r.prompt}"
    elif r.status == "STOPPED":
        s = f"stopped: {last}" if lines else r.reason
    elif r.status == "TIMEOUT":
        s = f"timeout: {last}"
    else:
        s = r.reason
    return f"[auto-yes x{len(r.answered)}] {s}" if r.answered else s


def live_tail(live: Live) -> str:
    """Latest output line of a running command (the first line after mark is the echo)."""
    t = live.text
    if live.mark < 0 or len(t) <= live.mark:
        return ""
    start = max(live.mark, len(t) - 2000)
    lines = [line for line in t[start:].split("\n") if line.strip()]
    if not lines or (start == live.mark and len(lines) <= 1):
        return ""
    return lines[-1].strip()


def exec_block_reason(status: str, ssh: str, reason: str) -> str | None:
    """Fleet commands only go to firewalls whose last full check reached the Advanced Shell."""
    if ssh == "Shell OK" and status != "FAIL":
        return None
    if ssh == "checking":
        return "check running - try again in a few seconds"
    if status == "PENDING":
        return "not checked yet"
    return reason or "Advanced Shell not reached"


def login(s: SshSession, live: Live, timeout: int, r: ExecResult, nothing: str, shell: bool = True) -> str | None:
    """Main menu text (Advanced Shell entered if shell), or None with r.reason ending in `nothing`."""
    live.state = "login"
    main_text = enter_menu(s, timeout)
    if main_text is None:
        s.exited(3.0)
        line = last_line(s.exit_error())
        r.reason = f"SSH login failed: {line}. {nothing}" if line else f"{NO_MENU} {nothing}"
        return None
    r.header = read_menu_header(main_text)  # identity for the per-firewall log
    live.state = "menu"
    if shell and not enter_advanced_shell(s, main_text, timeout):
        r.reason = f"{NO_SHELL} {nothing}"
        return None
    return main_text


def run_command(
    mode: str, command: str, open_session: Callable[[Callable[[str], None]], SshSession], timeout: int,
    cmd_timeout: int, live: Live, answer_yes: bool = False,
) -> ExecResult:
    """Runs one command on one firewall. open_session(on_text) starts the ssh session."""
    started = time.monotonic()
    r = ExecResult()
    # Queued behind max_parallel when the user pressed stop: never connect.
    if live.stop:
        r.status = "NOTRUN"
        r.reason = "Not run: stop pressed while this firewall was still queued (waiting for a free slot). Nothing sent."
        return r
    live.start, live.state = time.time(), "connect"

    def mirror(text: str) -> None:
        if not live.frozen:
            live.text = text

    s = open_session(mirror)
    live.session = s
    try:
        return _run(s, mode, command, timeout, cmd_timeout, live, answer_yes, r)
    finally:
        s.close()
        r.ms = int((time.monotonic() - started) * 1000)


def _run(
    s: SshSession, mode: str, command: str, timeout: int, cmd_timeout: int, live: Live, answer_yes: bool,
    r: ExecResult,
) -> ExecResult:
    main_text = login(s, live, timeout, r, "Nothing sent.", shell=mode == "shell")
    if main_text is None:
        return r
    levels = 2 if mode == "shell" else 1  # menu levels to leave on exit
    if mode == "shell":
        tok = uuid.uuid4().hex[:12]
        c = shell_command(command)
        sep = " " if c.endswith("&") else " ; "
        # The shell computes $((1+1)), so only the real output line reads "SSM_END_2_", never the echoed input.
        sent = c + sep + 'echo "SSM_END_$((1+1))_' + tok + ' rc=$?"'
        end_rx = "SSM_END_2_" + tok + r" rc=(?P<rc>\d+)"
    else:
        # Menu numbers are parsed, never guessed (see enter_advanced_shell).
        dc = re.findall(r"(\d+)\.\s*Device Console", main_text, re.ASCII)
        if not dc:
            r.reason = 'Key login OK, but "Device Console" not found in the menu (menu changed?). Nothing sent.'
            return r
        s.send_line(dc[-1])
        if not s.wait_for(r"console>\s*$", timeout):
            r.reason = "Key login OK, but Device Console prompt (console>) not reached. Nothing sent."
            return r
        sent = command.strip()
        end_rx = r"(?:^|\n)console>\s*$"

    if live.stop:
        r.status = "NOTRUN"
        r.reason = "Not run: stop pressed during login, before the command was sent. Nothing sent."
        exit_menus(s, levels)
        return r
    mark = s.pos
    s.send_line(sent)
    live.mark, live.state = mark, "running"

    # A command that waits for input is detected after 3 s of silence. By default it is NOT answered: the
    # session is closed, so nothing gets confirmed. With answer_yes, explicit y/n or yes/no choices get
    # "y" / "yes" (max 3 times); passwords and open questions never.
    answers: list[str] = []
    answered_len = -1
    until = time.monotonic() + cmd_timeout
    end: re.Match[str] | None = None
    ask: str | None = None
    while not live.stop and (left := until - time.monotonic()) > 0:
        hit = s.wait_for(rf"(?P<end>{end_rx})|(?P<more>-+\s*More\s*-+)", min(left, 1.0))
        if hit and hit.group("more"):
            s.send_raw(" ")
            continue
        if hit:
            end = hit
            break
        if s.eof:
            break
        if time.monotonic() - s.last_rx < _SILENCE or len(s.text) <= answered_len:
            continue
        lines = [line for line in s.text[mark:].split("\n") if line.strip()]
        tail = lines[-1].strip() if len(lines) > 1 else ""
        if not tail or not _ASK_RX.search(tail):
            continue
        reply = None
        if answer_yes and len(answers) < MAX_ANSWERS and "password" not in tail.lower():
            if re.search(r"\byes\s*/\s*no\b", tail, re.IGNORECASE):
                reply = "yes"
            elif re.search(r"\by\s*/\s*n\b", tail, re.IGNORECASE):
                reply = "y"
        if not reply:
            ask = tail
            break
        s.send_line(reply)
        answers.append(f"{tail} -> {reply}")
        answered_len = len(s.text)  # same question again only after new output
        s.last_rx = time.monotonic()
        live.state = "answered"
    r.answered = answers

    # Stop key or timeout: Ctrl+C reaches the remote PTY as SIGINT, like typing it in the shell. ping / top print
    # their summary and exit, so the end marker still follows. A command killed by the signal (tail -f) makes the
    # shell skip the marker: its prompt then ends the output, exit code unknown.
    intr = None
    if not end and not ask and not s.eof:
        intr = "user" if live.stop else "timeout"
        live.state = "stopping"
        intr_rx = rf"(?P<end>{end_rx})" + (r"|(?P<prompt>(?:^|\n)[^\n]*[#$]\s*$)" if mode == "shell" else "")
        for _ in range(2):
            if end or s.eof or live.kill:
                break
            s.send_raw("\x03")
            until = time.monotonic() + 5
            while not live.kill and (left := until - time.monotonic()) > 0:
                hit = s.wait_for(intr_rx, min(left, 0.5))
                if hit:
                    end = hit
                    break
                if s.eof:
                    break
    stop = s.pos - len(end.group(0)) if end else len(s.text)
    # Freeze the live tail at the command's end: the exit sequence (menus) is not part of the response.
    live.text, live.frozen, live.state = s.text[:stop], True, "exiting"
    r.output = remove_echo(s.text[mark:stop], sent)
    if intr:
        r.status = "STOPPED" if intr == "user" else "TIMEOUT"
        what = ("Stopped by user" if intr == "user" else
                f"No prompt within {cmd_timeout}s (interactive commands like ping or top never end)")
        if not end:
            how = ("Force stop pressed" if live.kill else "Output exceeded 1 MB" if s.cut else
                   "The command did not end on Ctrl+C")
            r.reason = f"{what}. {how} - session closed, the command may still run on the firewall until it notices. " \
                       "Partial output kept."
            return r
        if end.groupdict().get("rc"):
            r.rc = int(end.group("rc"))
        r.clean = True
        unknown = ", exit code unknown" if mode == "shell" and r.rc is None else ""
        r.reason = f"{what} - interrupted with Ctrl+C, output kept{unknown}."
        exit_menus(s, levels)
        return r
    if not end:
        if ask:
            r.status, r.prompt = "PROMPT", ask
            r.reason = (
                "Command started, then asked for input that auto-yes does not answer (password, open question or "
                "more than 3 questions) - session closed. It may be half done: check the firewall." if answer_yes
                else "Command waits for input - not answered, session closed (nothing confirmed). "
                     "Enable auto-yes for this run to answer y."
            )
        elif s.cut:
            r.reason = "Output exceeded 1 MB - session stopped, the command may not have finished. Partial output kept."
        else:
            r.status = "CLOSED"
            r.reason = "Firewall closed the session after the command (expected for reboot / shutdown)."
        return r
    r.status = "OK"
    if mode == "shell":
        r.rc = int(end.group("rc"))
    exit_menus(s, levels)
    return r


# --- logs ---

def who() -> str:
    try:
        user = getpass.getuser()
    except (KeyError, OSError):
        user = str(os.getuid())
    return f"{user} on {socket.gethostname()}"


def stamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def firewall_log_path(log_dir: Path, fw: Firewall) -> Path:
    """Stable per firewall (display name + host), so every run appends to the same file."""
    base = f"{fw.name}_{fw.host}" if fw.name and fw.name != fw.host else fw.host
    if fw.port != 22:
        base += f"_{fw.port}"
    return log_dir / (re.sub(r"[^A-Za-z0-9_.\-]", "_", base) + ".log")


def init_log_dir(log_dir: Path) -> str | None:
    """Logs hold commands and firewall output. Returns a notice if the folder had to be repaired."""
    return init_private_dir(log_dir, "Log folder", "--log-path",
                            "Older logs (command output) may have been read - check who created the folder.")


def append_log(path: Path, lines: Iterable[str]) -> None:
    """O_APPEND writes are atomic per call, so a scheduled run and the screen can append to the same file."""
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, ("\n".join(lines) + "\n").encode("utf-8"))
    finally:
        os.close(fd)


def run_log_entry(run_log: Path, fields: list[str], tail: list[str] | None = None,
                  details: list[str] | None = None, when: str | None = None) -> None:
    """fleet-runs.log entry: blank line, "==== <stamp> | <fields> | <user> | v<version> | <tail>", detail lines."""
    head = " | ".join(x for x in [f"==== {when or stamp()}", *fields, who(), f"v{__version__}", *(tail or [])] if x)
    append_log(run_log, ["", head, *(details or [])])


def run_tags(answer_yes: bool, critical: list[str], critical_tag: str = "CRITICAL (confirmed twice)") -> list[str]:
    return [t for t in ("AUTO-YES ON" if answer_yes else "", critical_tag if critical else "") if t]


def format_targets(targets: Iterable[Firewall]) -> str:
    return ", ".join(f"{fw.name} [{format_host_port(fw)}]" for fw in targets)


def firewall_log_lines(fw: Firewall, r: ExecResult, run: str, resp: str, when: str, label: str, command: str,
                       answer_yes: bool, critical: list[str], job_note: str = "") -> list[str]:
    ident = [f"{fw.name} ({format_host_port(fw)})"] + [
        f"{k.title()} {r.header[k]}" for k in ("hostname", "serial", "model", "firmware") if r.header.get(k)
    ]
    lines = [
        "",
        f"==== {when} | {label} > {command} | RUN: {run} | {r.ms / 1000:.1f}s{' | SCHEDULED' if job_note else ''}",
        f"Firewall : {' | '.join(ident)}",
        f"User     : {who()} | v{__version__} | EXPERIMENTAL - execution at own risk",
        *([f"Schedule : {job_note}"] if job_note else []),
        *([f"Auto-yes : {'ON (y/n questions answered yes)' if answer_yes else 'off'}"] if label != "Download" else []),
        *[f"Critical : {c} (confirmed twice)" for c in critical],
        *[f"Answered : {a}" for a in r.answered],
        f"Response : {resp}",
        *([f"File     : {r.file} | {r.size} bytes | SHA-256 {r.sha256}"] if r.sha256 else []),
    ]
    if r.output:
        lines += ["--- output ---", *r.output.split("\n"), "--------------"]
    if r.reason:
        lines.append(f"Detail   : {r.reason}")
    return lines

