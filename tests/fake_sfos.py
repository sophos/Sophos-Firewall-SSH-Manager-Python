"""Fake Sophos Firewall console, started in place of ssh by the engine tests.

Usage: python fake_sfos.py <scenario> <input-log-file> [<fs-root>]
Every line the tool sends is appended to the log, so tests can prove the dashboard is monitor-only.
With fs-root, the download's stage and clean-up lines run in the real /bin/sh, with the firewall's /log and /tmp
mapped to <fs-root>/log and <fs-root>/tmp, /proc/meminfo to <fs-root>/meminfo (missing = no memory check). A file
<fs-root>/slowcopy makes the copy hang until Ctrl+C.
HA layout as captured from a real SFOS 23 HA pair (fields "Name: value", trailing spaces, double spaces in
menu items); standalone layout with padded fields as in older firmware.
"""

import os
import re
import select
import subprocess
import sys
import time

SCENARIO, LOG = sys.argv[1], sys.argv[2]
FS = sys.argv[3] if len(sys.argv) > 3 else ""

HEADER_HA = (
    "\nSophos Firmware Version: SFOS 23.0.0 GA-Build371 \nModel: XGS3380 \nHostname: fw01.example.com \n"
    "HA node name: Node1 \nCurrent status: Primary (Active) from 10:17:28 AM, Nov 21, 2026 \n"
)
HEADER_STANDALONE = """\
Sophos Firmware Version SFOS 21.0.0 GA-Build169

Model             : XGS2100
Hostname          : fw02
"""
# Trailing spaces are real SFOS 23 output, hence explicit strings.
MAIN = "\n".join([
    "", "Main Menu ", "",
    "    1.  Network  Configuration", "    2.  System   Configuration", "    3.  Route    Configuration ",
    "    4.  Device Console ", "    5.  Device Management", "    6.  VPN Management",
    "    7.  Shutdown/Reboot Device", "    0.  Exit ", "", "    Select Menu Number [0-7]: ",
])
DEVICE_MGMT = """
    1.  Reset to Factory Defaults
    2.  Show Firmware(s)
    3.  Advanced Shell
    4.  Flush Device Reports
    0.  Exit

    Select Menu Number [0-4]: """
DEVICE_MGMT_NO_SHELL = DEVICE_MGMT.replace("3.  Advanced Shell", "3.  Show Licenses")
UPTIME = " 14:25:01 up 12 days,  3:04,  1 user,  load average: 0.15, 0.20, 0.18\r\n"


def out(text: str) -> None:
    # A real console uses CRLF and colors; the engine must strip both.
    sys.stdout.write(text.replace("\n", "\r\n").replace("Main Menu", "\x1b[1mMain Menu\x1b[0m"))
    sys.stdout.flush()


def read_line() -> str | None:
    # Lines end with CR, like keys typed into a terminal (the firewall's pty maps CR to NL).
    buf = b""
    while True:
        c = os.read(0, 1)  # unbuffered: select() must see every pending byte
        if not c:
            if not buf:
                return None
            break
        if c in b"\r\n":
            break
        buf += c
    line = buf.decode("utf-8", "replace")
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")
    return line


END_RX = re.compile(r'^(?P<cmd>.*?)\s*;?\s*echo "SSM_END_\$\(\(1\+1\)\)_(?P<tok>\w+) rc=\$\?"$')


def key_ready(wait: float) -> str | None:
    r, _, _ = select.select([0], [], [], wait)
    return os.read(0, 1).decode() if r else None


def fake_df() -> str:
    """df -Pk output for the fake /tmp: <fs-root>/tmp_free_kb if present, else plenty (the host's /tmp may be a
    small tmpfs)."""
    try:
        with open(os.path.join(FS, "tmp_free_kb"), encoding="ascii") as f:
            free = int(f.read())
    except FileNotFoundError:
        free = 16_000_000
    return f"printf 'Filesystem 1024-blocks Used Available Capacity Mounted\\nnone 16204076 0 {free} 0%% /tmp\\n'"


def run_download_line(line: str) -> None:
    if line.startswith("f=") and os.path.exists(os.path.join(FS, "slowcopy")):
        while key_ready(10) != "\x03":
            pass
        out("^C\n")
        return
    # One pass: the sandbox itself may be below /tmp (Linux), so a second replace would map it again.
    mapped = (re.sub(r"'/(log|tmp)/", lambda m: f"'{FS}/{m.group(1)}/", line).replace("df -Pk /tmp", fake_df())
              .replace("/proc/meminfo", f"{FS}/meminfo"))
    out(subprocess.run(["/bin/sh", "-c", mapped], capture_output=True, text=True, check=False).stdout)


def run_shell_command(cmd: str) -> int | None:
    """Prints the command's output; returns its exit code, or None if the session must end (reboot)."""
    if FS and cmd.startswith(("f='/log/", "rm -f '/tmp/")):
        run_download_line(cmd)
    elif cmd == "uptime":
        out(UPTIME)
    elif cmd == "false":
        return 1
    elif cmd == "ask":
        out("Are you sure? (y/n) ")
        answer = read_line()
        out("done\n" if answer == "y" else "aborted\n")
        return 0 if answer == "y" else 1
    elif cmd == "askpass":
        out("Password: ")
        read_line()
        return 1
    elif cmd == "more":
        out("line1\n --More-- ")
        while key_ready(10) != " ":
            pass
        out("\rline2\n")
    elif cmd == "sleepy":  # like ping: runs until Ctrl+C, then prints a summary
        while True:
            out("tick\n")
            if key_ready(0.3) == "\x03":
                out("^C\n3 packets transmitted\n")
                return 0
    elif cmd == "stubborn":  # ignores Ctrl+C
        while True:
            out("tick\n")
            key_ready(0.3)
    elif cmd == "reboot":
        out("Rebooting...\n")
        return None
    else:
        out(f"sh: {cmd}: command not found\n")
        return 127
    return 0


def shell(prompt: str) -> bool:
    """Returns False when the session ended (reboot)."""
    out(prompt)
    while (line := read_line()) is not None:
        out(line + "\n")  # terminal echo
        m = END_RX.match(line)
        cmd = m.group("cmd") if m else line
        if cmd == "exit":
            return True
        rc = run_shell_command(cmd)
        if rc is None:
            return False
        if m:
            out(f"SSM_END_2_{m.group('tok')} rc={rc}\n")
        out(prompt)
    return False


def device_console() -> None:
    out("console> ")
    while (line := read_line()) is not None:
        out(line + "\n")
        if line == "exit":
            return
        if line.startswith("system diagnostics show version-info"):
            out("Firmware Version  SFOS 23.0.0 GA-Build371\nModel  XGS3380\n")
        else:
            out("Error: unknown command\n")
        out("console> ")


def console(header: str, device_mgmt: str, prompt: str) -> None:
    out(header + MAIN)
    while (line := read_line()) is not None:
        if line == "5":
            out(device_mgmt)
            while (sub := read_line()) is not None:
                if sub == "3" and "Advanced Shell" in device_mgmt:
                    if not shell(prompt):
                        return
                    out(device_mgmt)
                elif sub == "0":
                    break
                else:
                    out(device_mgmt)
            out(MAIN)
        elif line == "4":
            device_console()
            out(MAIN)
        elif line == "0":
            return
        else:
            out(MAIN)


if SCENARIO == "ha":
    console(HEADER_HA, DEVICE_MGMT, "XGS3380_RL01_SFOS 23.0.0 GA-Build371 HA-Primary# ")
elif SCENARIO == "standalone":
    console(HEADER_STANDALONE, DEVICE_MGMT, "XGS2100_RL01_SFOS 21.0.0 GA-Build169# ")
elif SCENARIO == "banner":
    out("Unauthorized access prohibited.\nPress <Enter> to continue")
    read_line()
    console(HEADER_STANDALONE, DEVICE_MGMT, "fw# ")
elif SCENARIO == "noshell":
    console(HEADER_STANDALONE, DEVICE_MGMT_NO_SHELL, "fw# ")
elif SCENARIO == "denied":
    sys.stderr.write("admin@192.0.2.1: Permission denied (publickey).\r\n")
    sys.exit(255)
elif SCENARIO == "keychanged":
    sys.stderr.write("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\r\n"
                     "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\r\n"
                     "Host key verification failed.\r\n")
    sys.exit(255)
elif SCENARIO == "silent":
    time.sleep(30)  # logged in, but no menu ever appears
elif SCENARIO == "flood":
    out("x" * 200_000)
    time.sleep(30)
