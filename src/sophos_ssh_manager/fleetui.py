"""Fleet command screen (EXPERIMENTAL): select firewalls, pre-check, type one command, confirm with RUN (and
CONFIRM <n> for critical commands), watch the live table, read the full responses. Opened with [X] from the
dashboard or with --fleet.

Port of Read-FleetSelection, Start-FleetExecInteractive, Invoke-PreCheck, Read-FleetCommand, Show-DryRun,
Write-CriticalWarning, Show-DownloadDryRun, Invoke-DownloadFlow, Invoke-FleetCommand and Invoke-Main of
SophosFleetExec.ps1. Differences: it runs in the
same terminal (no second window); the "When?" answer hands the run to jobs as a scheduled job.
"""

from __future__ import annotations

import dataclasses
import re
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import partial
from pathlib import Path

from . import fsguard, jobs, passstore
from .askpass import LAUNCHER, askpass_env
from .checks import run_check
from .commands import session_opener
from .engine import SshSession, start_helper
from .errors import ToolError
from .fleet import (
    CRITICAL_LIMIT,
    LABELS,
    MAX_ANSWERS,
    MAX_OUTPUT,
    MODES,
    ExecResult,
    Live,
    append_log,
    critical_matches,
    exec_block_reason,
    firewall_log_lines,
    firewall_log_path,
    format_targets,
    init_log_dir,
    is_command_text,
    live_tail,
    response_summary,
    run_color,
    run_command,
    run_log_entry,
    run_state,
    run_tags,
    shell_command,
    shell_end_problem,
    stamp,
)
from .keymgr import check_key_health, key_present
from .screens import Context, read_choice, read_valid, read_yes_no, wait_enter, write_lines, write_title
from .sshargs import SCP, SSH, login_ssh_args, scp_download_args
from .store import Firewall, format_host_port, load_firewalls
from .term import clean, fit, flush_input, keys_only, paint, read_raw, size
from .transfer import DOWNLOAD_DIR, init_transfer_dir, is_transfer_name, make_folders, run_download, transfer_plan

Opener = Callable[[Firewall], Callable[[Callable[[str], None]], SshSession]]
ScpStarter = Callable[[Firewall], Callable[[str, Path], "subprocess.Popen[bytes]"]]

SCHEDULE_HINT = ("New scheduled job: back in the menu pick [1] or [2], type the command, then at When? enter e.g. "
                 "tomorrow 02:00.")

COLS = {"N": 4, "Name": 20, "Host": 24, "Run": 9, "Time": 8}
# Keys as decode_keys names them: a lone Esc only. Arrow and page keys are escape sequences too; matching on the
# ESC byte made them stop (and a second one force-stop) every firewall.
STOP_KEYS = frozenset({"\x03", "s", "S", "Esc"})
_SELECTION_RX = re.compile(r"(\d{1,6})(?:-(\d{1,6}))?", re.ASCII)


@dataclass(frozen=True)
class FleetConfig:
    max_parallel: int = 8
    timeout: int = 10
    cmd_timeout: int = 60
    log_dir: Path = Path()
    dry_run: bool = False
    transfer_dir: Path = Path()
    transfer_timeout: int = 600
    max_download_mb: int = 2048

    @property
    def run_log(self) -> Path:
        return self.log_dir / "fleet-runs.log"


@dataclass
class RunRow:
    n: int
    fw: Firewall
    log: Path
    live: Live = field(default_factory=Live)
    res: ExecResult | None = None
    run: str = ""
    resp: str = ""


def read_fresh(prompt: str) -> str:
    flush_input(sys.stdin.fileno())
    return input(f"{prompt}: ").strip()


# --- selection and pre-check ---

def parse_selection(text: str, count: int) -> list[int] | str:
    """'all' or numbers/ranges "1,3,5-7" -> sorted 1-based indexes, or an error text."""
    sel = text.strip().lower()
    if sel == "all":
        return list(range(1, count + 1))
    picked: set[int] = set()
    for part in [p for p in re.split(r"[,\s]+", sel) if p]:
        m = _SELECTION_RX.fullmatch(part)
        if not m:
            return f"Invalid selection: {part}"
        a = int(m.group(1))
        b = int(m.group(2)) if m.group(2) else a
        a, b = min(a, b), max(a, b)
        if a < 1 or b > count:
            return f"Out of range: {part} (1-{count})"
        picked.update(range(a, b + 1))
    return sorted(picked)


def read_fleet_selection(items: list[tuple[Firewall, str | None]]) -> list[Firewall]:
    """Blocked items are listed but cannot be selected."""
    ok = sorted((fw for fw, why in items if not why), key=lambda f: f.name)
    blocked = sorted(((fw, why) for fw, why in items if why), key=lambda x: x[0].name)
    for i, fw in enumerate(ok, 1):
        print(paint(f"   {i:>3}  {clean(fw.name)[:20]:<20} {format_host_port(fw)}", "Green"))
    if blocked:
        print(paint(f"\n  Blocked - offline or error, not selectable ({len(blocked)}):", "Red"))
        for fw, why in blocked:
            print(paint(f"     -  {clean(fw.name)[:20]:<20} {format_host_port(fw)}  {clean(why)}", "DarkGray"))
    print()
    if not ok:
        write_lines("Yellow", "No firewall is eligible (all offline or with errors). Fix them on the dashboard first.")
        return []
    while True:
        text = input("  Select firewalls: all | 1,3,5-7 (Enter = cancel): ").strip()
        if not text:
            return []
        picked = parse_selection(text, len(ok))
        if isinstance(picked, list):
            return [ok[i - 1] for i in picked]
        write_lines("Yellow", f"{picked}. Try again or Enter to cancel.")


def precheck(ctx: Context, targets: list[Firewall], cfg: FleetConfig, blocked: list[str]) -> list[Firewall]:
    """Fresh full check (same as the dashboard): its state can be up to 2 h old. Offline / failing firewalls are
    dropped before any command."""
    write_lines("DarkGray", f"Pre-check (key login + Advanced Shell) on {len(targets)} firewall(s) ...")
    with ThreadPoolExecutor(cfg.max_parallel) as pool:
        futures = {fw.id: pool.submit(run_check, fw.host, fw.port, "full", cfg.timeout,
                                      session_opener(ctx.session, fw, cfg.timeout)) for fw in targets}
        ok = []
        for fw in targets:  # selection order
            r = futures[fw.id].result()
            why = exec_block_reason(r.status, r.ssh, r.reason)
            if why:
                blocked.append(f"{fw.name} ({format_host_port(fw)}): {why}")
                print(paint(f"    BLOCKED  {clean(fw.name)[:20]:<20} {clean(why)}", "Red"))
            else:
                ok.append(fw)
                print(paint(f"    ready    {clean(fw.name)}", "Green"))
    print()
    return ok


# --- command input and confirmations ---

def read_fleet_command(count: int, jobs_info: str) -> tuple[str, str, str] | str | None:
    """(mode, label, command), 'back' to ask again, 'jobs' for the job list, None to quit. Download: mode
    "download", command "/log/<name>"."""
    write_lines("Gray", " [1] Advanced Shell   Linux shell (e.g. uptime, df -h, ping)",
                " [2] Device Console   Sophos CLI, prompt console> (commands like show / set / system)",
                f" [3] Scheduled jobs   list / cancel ({jobs_info}) - to schedule: pick 1 or 2, then enter a time "
                "at When?",
                f" [4] Download file    copy one file from {DOWNLOAD_DIR} of every target to this computer",
                " [Enter] Quit")
    c = read_choice("  Choose", ["1", "2", "3", "4"], "Enter 1 to 4, or Enter to quit.")
    if not c:
        return None
    if c == "3":
        return "jobs"
    if c == "4":
        print("\n  " + f"\x1b[30;46m DOWNLOAD FROM {count} FIREWALL(S) \x1b[0m"
              + paint(f"  file name in {DOWNLOAD_DIR} (no folders, no wildcards), Enter = back", "DarkGray"))
        name = re.sub(rf"(?i)\A{re.escape(DOWNLOAD_DIR)}/", "", input(paint(f"  {DOWNLOAD_DIR}/", "Cyan")).strip())
        if not name:
            return "back"
        if not is_transfer_name(name):
            write_lines("Red", "Rejected: file name only, letters, digits, . _ - (max 128), not ending in a dot, no "
                        "Windows device name (CON, NUL ...).")
            return "back"
        return "download", LABELS["download"], f"{DOWNLOAD_DIR}/{name}"
    mode = "shell" if c == "1" else "console"
    label = MODES[mode]
    # Colored prompt and echo: the text typed here goes to every target, so it must not look like a menu answer.
    banner = f"\x1b[30;43m COMMAND TO RUN ON {count} FIREWALL(S) \x1b[0m"
    print("\n  " + banner + paint(f"  {label}, one line, Enter = back", "DarkGray"))
    try:
        command = input("  \x1b[93m> ").strip()
    finally:
        # Also on Ctrl+C / Ctrl+D: the terminal must not stay yellow.
        print("\x1b[0m", end="", flush=True)
    if not command:
        return "back"
    if not is_command_text(command):
        write_lines("Red", "Rejected: only printable ASCII (no umlauts, smart quotes, dashes from Word) and max 1000 "
                    "characters.")
        return "back"
    why = shell_end_problem(command) if mode == "shell" else None
    if why:
        write_lines("Red", f"Rejected: {why}")
        return "back"
    return mode, label, command


def critical_warning(findings: list[str], count: int, answer_yes: bool) -> None:
    """Same box for the real confirmation and the dry run, so a dry run shows what the real run will demand."""
    write_lines("Red", "", "======================== CRITICAL COMMAND ========================",
                *[f" - {f}" for f in findings], f"Target: {count} firewall(s) at the same time.",
                *(["An accidental reboot / shutdown here takes down every selected site."] if count > 1 else []),
                *(["AUTO-YES ON: y/n questions are answered yes."] if answer_yes else []),
                f"A real run requires typing CONFIRM {count} after RUN.",
                "==================================================================")


def run_stamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def _dry_targets(targets: list[tuple[Firewall, str]], cfg: FleetConfig, blocked: list[str]) -> None:
    """Target table of a dry run (last column: log file or download destination) and what the pre-check dropped."""
    width, _ = size()
    print(paint(f"  Targets ({len(targets)}):", "White"))
    for i, (fw, where) in enumerate(targets, 1):
        print(paint(" " + fit(i, 4) + fit(fw.name, 20) + fit(format_host_port(fw), 24)
                    + fit(where, max(10, width - 49)), "Green"))
    if cfg.dry_run:
        write_lines("DarkGray",
                    "Pre-check skipped (dry-run session): a real run first drops offline / failing firewalls.")
    if blocked:
        write_lines("Red", f"Not targeted - blocked by pre-check ({len(blocked)}):")
        write_lines("DarkGray", *[f"   - {clean(b)}" for b in blocked])


def read_run(verb: str, doing: str, again: str, show: Callable[[], None]) -> bool:
    """RUN confirms, DRY shows the dry run and asks again, anything else cancels."""
    ans = read_fresh(f"  Type RUN to {verb}, DRY for a dry run without {doing} (anything else = cancel)")
    while ans == "DRY":
        show()
        ans = read_fresh(f"  Type RUN to {again}, DRY to show again (anything else = cancel)")
    if ans != "RUN":
        print("  Cancelled.\n")
    return ans == "RUN"


def show_dry_run(targets: list[Firewall], mode: str, command: str, answer_yes: bool, critical: list[str],
                 cfg: FleetConfig, blocked: list[str], at: datetime | None = None) -> None:
    """Shows exactly what a run would do. Opens no SSH session; only fleet-runs.log gets a DRY RUN entry."""
    label = MODES[mode]
    path = "main menu > Device Management > Advanced Shell" if mode == "shell" else "main menu > Device Console"
    sent = (shell_command(command) + '   (+ end marker "; echo SSM_END_... rc=$?" for the exit code)'
            if mode == "shell" else command)
    print(paint("\n  ---------------- DRY RUN - nothing is sent to any firewall ----------------", "Cyan"))
    write_lines("Gray", f"Mode     : {label} ({path})", f"Sent     : {sent}")
    if at:
        write_lines("Yellow", f"When     : {jobs.format_job_time(at)} (this computer's clock) - unattended, fresh "
                    f"pre-check first, skipped if started more than {jobs.GRACE_MIN} min late")
    else:
        write_lines("Gray", "When     : now")
    write_lines("Red" if answer_yes else "Gray",
                "Auto-yes : " + (f"ON - y/n questions answered yes, max {MAX_ANSWERS} per firewall" if answer_yes
                                 else "off - questions are not answered"))
    if critical:
        write_lines("Red", f"Critical : YES - see warning below, a real run needs CONFIRM {len(targets)}")
    else:
        write_lines("Gray", f"Critical : no match. {CRITICAL_LIMIT}")
    write_lines("Gray", f"Timeout  : {cfg.cmd_timeout}s per firewall, max {cfg.max_parallel} parallel",
                f"Logs     : {cfg.log_dir}", "")
    _dry_targets([(fw, firewall_log_path(cfg.log_dir, fw).name) for fw in targets], cfg, blocked)
    if critical:
        critical_warning(critical, len(targets), answer_yes)
    print(paint("  ---------------------------------------------------------------------------\n", "Cyan"))
    schedule = [f"SCHEDULE FOR {jobs.format_job_time(at)}"] if at else []
    run_log_entry(cfg.run_log, [f"{label} > {command}", f"{len(targets)} firewall(s)", "DRY RUN", *schedule,
                                *run_tags(answer_yes, critical, "CRITICAL")],
                  ["nothing sent"], [f"     targets: {format_targets(targets)}"])


def show_download_dry_run(targets: list[Firewall], command: str, cfg: FleetConfig, blocked: list[str]) -> None:
    """Opens no SSH session and creates no folder; only fleet-runs.log gets a DRY RUN entry."""
    name = command.rsplit("/", 1)[-1]
    print(paint("\n  ---------------- DRY RUN - nothing is downloaded ----------------", "Cyan"))
    write_lines("Gray", f"Download : {command} from every target (Advanced Shell copies it to /tmp, scp fetches the "
                "copy, the copy is deleted)",
                f"Saved to : {cfg.transfer_dir}/<firewall>/ - an existing file is kept, the new one gets a time stamp",
                f"Limits   : {cfg.transfer_timeout}s and {cfg.max_download_mb} MB per firewall, max "
                f"{cfg.max_parallel} parallel", f"Logs     : {cfg.log_dir}", "")
    plan = transfer_plan(targets, name, run_stamp(), cfg.transfer_dir)
    _dry_targets([(t.fw, str(t.dest.relative_to(cfg.transfer_dir))) for t in plan], cfg, blocked)
    print(paint("  -----------------------------------------------------------------\n", "Cyan"))
    run_log_entry(cfg.run_log, [f"{LABELS['download']} > {command}", f"{len(targets)} firewall(s)", "DRY RUN"],
                  ["nothing downloaded"], [f"     targets: {format_targets(targets)}"])


def download_flow(ctx: Context, targets: list[Firewall], command: str, cfg: FleetConfig, blocked: list[str]) -> None:
    """RUN / DRY confirmation, then the download. Not schedulable."""
    if cfg.dry_run:
        show_download_dry_run(targets, command, cfg, blocked)
        write_lines("Cyan", "Dry-run session: nothing downloaded. To download, leave and open the fleet command "
                    "without dry run.", "")
        return
    write_lines("Yellow", f"About to download {command} from {len(targets)} firewall(s) to {cfg.transfer_dir}/"
                "<firewall>/")
    if not read_run("download", "downloading", "download now",
                    partial(show_download_dry_run, targets, command, cfg, blocked)):
        return
    notice = init_transfer_dir(cfg.transfer_dir)
    if notice:
        write_lines("Yellow", notice)
    run_fleet(ctx, targets, "download", command, False, [], cfg, blocked)


# --- the run ---

def _run_row(rw: RunRow, width: int) -> str:
    sec: float | None
    if rw.res:
        run, color, sec, resp = rw.run, run_color(rw.run), rw.res.ms / 1000, rw.resp
    else:
        run = rw.live.state or "queued"
        color = "Cyan" if rw.live.state else "DarkGray"
        sec = time.time() - rw.live.start if rw.live.start else None
        resp = rw.live.tail or live_tail(rw.live)
    t = f"{sec:.1f}s" if sec is not None else "-"
    resp_w = max(10, width - (1 + sum(COLS.values())))
    # TABs (Device Console output) render up to 8 columns but count as 1: collapse whitespace, or rows wrap.
    resp_color = run_color(rw.run) if rw.res and rw.run != "OK" else "Gray"
    return (" " + fit(rw.n, COLS["N"]) + fit(rw.fw.name, COLS["Name"]) + fit(format_host_port(rw.fw), COLS["Host"])
            + paint(fit(run, COLS["Run"]), color) + fit(t, COLS["Time"])
            + paint(fit(re.sub(r"\s+", " ", clean(resp)), resp_w), resp_color))


def _run_header() -> str:
    return paint(" " + fit("#", COLS["N"]) + fit("NAME", COLS["Name"]) + fit("HOST:PORT", COLS["Host"])
                 + fit("RUN", COLS["Run"]) + fit("TIME", COLS["Time"]) + "RESPONSE", "White")


def run_fleet(ctx: Context, targets: list[Firewall], mode: str, command: str, answer_yes: bool, critical: list[str],
              cfg: FleetConfig, blocked: list[str],
              opener: Opener | None = None, job_note: str = "", scp: ScpStarter | None = None) -> str:
    """Runs the command (mode "download": downloads the file) on every target in parallel with a live table.
    Returns the "Done: ..." line. job_note: set for a scheduled run; tags its log entries."""
    label = LABELS[mode]
    is_dl = mode == "download"
    when = stamp()
    dests: dict[str, Path] = {}
    if is_dl:
        plan = transfer_plan(targets, command.rsplit("/", 1)[-1], run_stamp(), cfg.transfer_dir)
        make_folders(plan)
        dests = {t.fw.id: t.dest for t in plan}
    tags = [*([f"SCHEDULED ({job_note})"] if job_note else []), *run_tags(answer_yes, critical)]
    run_log_entry(cfg.run_log, [f"{label} > {command}", f"{len(targets)} firewall(s)", *tags],
                  ["EXPERIMENTAL - execution at own risk"],
                  [*[f"     CRITICAL  {c}" for c in critical], *[f"     BLOCKED (pre-check)  {b}" for b in blocked]],
                  when=when)
    rows = [RunRow(n=i, fw=fw, log=firewall_log_path(cfg.log_dir, fw)) for i, fw in enumerate(targets, 1)]
    if opener is None or (is_dl and scp is None):
        env = askpass_env(ctx.session.paths, passstore.for_paths(ctx.session.paths))
    if opener is None:

        def opener(fw: Firewall) -> Callable[[Callable[[str], None]], SshSession]:
            args = login_ssh_args(fw, ctx.session.paths, cfg.timeout, ctx.session.algos)
            return lambda on_text: SshSession(SSH, args, env, max_text=MAX_OUTPUT, on_text=on_text)
    if is_dl and scp is None:

        def scp(fw: Firewall) -> Callable[[str, Path], subprocess.Popen[bytes]]:
            return lambda remote, local: start_helper(
                SCP, scp_download_args(fw, ctx.session.paths, cfg.timeout, ctx.session.algos, remote, local), env)

    width, height = size()
    tag_text = "".join(f" | {t}" for t in tags)
    print(paint(f"\n  {when}  {label} > {command}   ({len(targets)} firewall(s), max {cfg.max_parallel} parallel)"
                f"{tag_text}", "Red" if answer_yes else "Cyan"))
    print(_run_header())
    fd = sys.stdin.fileno()
    live_mode = sys.stdin.isatty() and sys.stdout.isatty()
    # A list taller than the window gets a fixed-height view: a count line, the running firewalls and the
    # latest finished ones; the full table follows at the end.
    compact = len(rows) + 9 >= height
    slots = max(3, height - 11) if compact else len(rows)
    region = slots + 1 + int(compact)
    finished: list[RunRow] = []
    stopped: float | None = None
    killed = False
    hint = ("  Stop all: S, Esc or Ctrl+C - aborts the downloads, partial files are deleted" if is_dl else
            "  Stop all: S, Esc or Ctrl+C - sends Ctrl+C to the firewalls, output is kept and logged")

    def draw() -> None:
        lines = []
        if compact:
            running = sum(1 for rw in rows if not rw.res and rw.live.state)
            queued = sum(1 for rw in rows if not rw.res and not rw.live.state)
            res = ", ".join(f"{k} {v}" for k, v in Counter(rw.run for rw in rows if rw.res).items())
            lines.append(paint(fit(f"  running {running}  queued {queued}  done {len(finished)}"
                                   f"{f' ({res})' if res else ''}  - showing running + latest finished, full table at "
                                   "the end", width), "White"))
            show = [rw for rw in rows if not rw.res and rw.live.state] + finished[::-1]
            lines += [_run_row(rw, width) for rw in show[:slots]]
            lines += [""] * (slots - min(slots, len(show)))
        else:
            lines += [_run_row(rw, width) for rw in rows]
        lines.append(paint(fit(hint, width), "Yellow"))
        sys.stdout.write(f"\x1b[{region}F" + "".join(f"{line}\x1b[K\n" for line in lines))
        sys.stdout.flush()

    def on_key(keys: list[str]) -> None:
        nonlocal stopped, killed, hint
        if not any(k in STOP_KEYS for k in keys):
            return
        open_rows = [rw for rw in rows if not rw.res]
        if stopped is None:
            stopped = time.monotonic()
            for rw in open_rows:
                rw.live.stop = True
            # Queued firewalls never start after a stop: say so, or a stop looks like "10 s on every firewall".
            sent = sum(1 for rw in open_rows if rw.live.mark >= 0)
            hint = (f"  Stopping: {sent} download(s) aborted, {len(open_rows) - sent} not started = NOT RUN. "
                    "Again = force stop" if is_dl else
                    f"  Stopping: Ctrl+C to {sent} running, {len(open_rows) - sent} not started = NOT RUN. "
                    "Waiting up to 10 s for output. Again = force stop")
        # A double-tapped Ctrl+C must not skip the graceful stop.
        elif not killed and time.monotonic() - stopped >= 1:
            killed = True
            for rw in open_rows:
                rw.live.kill = True
                if rw.live.session:
                    rw.live.session.kill()  # this run's sessions only, never the dashboard's checks
            hint = "  Force stop: sessions closed, partial output is logged"
        else:
            return
        if not live_mode:
            write_lines("Yellow", hint)

    def log_firewall(rw: RunRow) -> None:
        append_log(rw.log, firewall_log_lines(rw.fw, rw.res or ExecResult(), rw.run, rw.resp, when, label, command,
                                              answer_yes, critical, job_note))

    def on_result(rw: RunRow, res: ExecResult) -> None:
        # Force stop kills ssh: the worker then sees a closed session, not a stop.
        if rw.live.kill and res.status not in ("OK", "STOPPED", "NOTRUN"):
            if rw.live.mark < 0:
                res.status, res.reason = "NOTRUN", "Not run: force-stopped before the command was sent. Nothing sent."
            elif is_dl:
                res.status = "STOPPED"
                res.reason = "Force-stopped by user - download aborted, partial file deleted." + (
                    f" Temporary copy {res.leftover} is still on the firewall: remove it in the Advanced Shell "
                    f"(rm {res.leftover})." if res.leftover else "")
            else:
                res.status = "STOPPED"
                res.reason = ("Force-stopped by user - session closed, the command may still run on the firewall until "
                              "it notices. Partial output kept.")
        rw.res, rw.run, rw.resp = res, run_state(res), response_summary(res)
        log_firewall(rw)
        append_log(cfg.run_log, [f"     {rw.run:<6} {rw.fw.name} ({format_host_port(rw.fw)}) {res.ms / 1000:.1f}s: "
                                 f"{rw.resp}"])
        finished.append(rw)
        if not live_mode:
            print(_run_row(rw, width))

    pool = ThreadPoolExecutor(cfg.max_parallel, thread_name_prefix="fleet")
    try:
        if live_mode:
            sys.stdout.write("\n" * region)
        else:
            write_lines("Yellow", hint)
        if is_dl and scp is not None:
            max_bytes = cfg.max_download_mb << 20
            jobs: dict[Future[ExecResult], RunRow] = {
                pool.submit(run_download, command, dests[rw.fw.id], opener(rw.fw), scp(rw.fw), cfg.timeout,
                            cfg.transfer_timeout, max_bytes, rw.live): rw
                for rw in rows
            }
        else:
            jobs = {
                pool.submit(run_command, mode, command, opener(rw.fw), cfg.timeout, cfg.cmd_timeout, rw.live,
                            answer_yes): rw
                for rw in rows
            }
        with keys_only(fd):
            while jobs:
                for fut in [f for f in jobs if f.done()]:
                    rw = jobs.pop(fut)
                    try:
                        res = fut.result()
                    except Exception as e:  # noqa: BLE001 - a crash becomes this firewall's result, the others go on
                        res = ExecResult(reason=f"Worker crashed: {e}. Partial output may be lost.")
                    on_result(rw, res)
                if live_mode:
                    keys = read_raw(fd, 0.1)
                    if keys:
                        on_key(keys)
                    draw()
                else:
                    time.sleep(0.1)
        hint = "  Stopped by user." if stopped is not None else ""
        if live_mode:
            draw()
        if compact:
            print("\n" + _run_header())
            for rw in rows:
                print(_run_row(rw, width))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
        # Aborted run (error): log what each unfinished firewall sent so far.
        for rw in [r for r in rows if not r.res]:
            sent = rw.live.mark >= 0
            if rw.live.session:
                rw.live.session.kill()
            rw.res = ExecResult(
                output=rw.live.text[rw.live.mark:].strip() if sent else "",
                ms=int((time.time() - rw.live.start) * 1000) if rw.live.start else 0,
                reason=("Interrupted: the tool stopped before this download finished. A partial .part file may "
                        "remain in the transfer folder." if sent and is_dl else
                        "Interrupted: the tool stopped before this firewall finished. The command may still run on "
                        "the firewall. Partial output kept." if sent else
                        "Interrupted: the tool stopped before the command was sent. Nothing sent."),
            )
            rw.run, rw.resp = "INTERRUPTED", rw.res.reason
            try:
                log_firewall(rw)
                append_log(cfg.run_log, [f"     INTERRUPTED {rw.fw.name} ({format_host_port(rw.fw)}): {rw.resp}"])
            except OSError:
                pass

    n = {"OK": 0, "STOPPED": 0, "TIMEOUT": 0, "NOT RUN": 0, "FAILED": 0}
    closed = 0
    for rw in rows:
        n[rw.run if rw.run in n else "FAILED"] += 1  # INTERRUPTED counts as FAILED
        closed += rw.res is not None and rw.res.status == "CLOSED"
    done = (f"Done: OK {n['OK']}" + (f" ({closed} closed by firewall, e.g. reboot)" if closed else "")
            + (f"  TIMEOUT {n['TIMEOUT']}" if n["TIMEOUT"] else "")
            + (f"  STOPPED {n['STOPPED']}" if n["STOPPED"] else "")
            + (f"  NOT RUN {n['NOT RUN']} (stopped before sent)" if n["NOT RUN"] else "") + f"  FAILED {n['FAILED']}")
    append_log(cfg.run_log, [f"     {done}"])

    # Full responses (the table shows one line each) with each firewall's log file.
    for rw in rows:
        res = rw.res or ExecResult()
        color = run_color(rw.run)
        head = f"\n=== {clean(rw.fw.name)} ({format_host_port(rw.fw)})  RUN: {rw.run}  {res.ms / 1000:.1f}s"
        print(paint(head, color))
        print(clean_block(res.output) if res.output else paint("(no response)", "DarkGray"))
        write_lines("Yellow", *[f"Auto-answered: {clean(a)}" for a in res.answered])
        write_lines(color, *[x for x in (f"Asked: {clean(res.prompt)}" if res.prompt else "", res.reason) if x])
        write_lines("DarkGray", f"Log: {rw.log}")
    color = "Red" if n["FAILED"] else "Yellow" if n["STOPPED"] or n["TIMEOUT"] or n["NOT RUN"] else "Green"
    print(paint(f"\n  {done}", color))
    if is_dl:
        write_lines("DarkGray", f"Files: {cfg.transfer_dir} (one folder per firewall)")
    write_lines("DarkGray",
                f"Logs: {cfg.log_dir} (one file per firewall, appended per run; fleet-runs.log = run index)", "")
    return done


def clean_block(text: str) -> str:
    """Multi-line firewall output for the terminal: control characters removed per line, lines kept."""
    return "\n".join(clean(line) for line in text.split("\n"))


# --- session ---

def fleet_session(ctx: Context, targets: list[Firewall], cfg: FleetConfig) -> None:
    """The fleet screen loop: pre-check, then commands until Enter. Port of Invoke-Main."""
    notice = init_log_dir(cfg.log_dir)
    write_title("Fleet command - DRY-RUN SESSION" if cfg.dry_run else "Fleet command (EXPERIMENTAL)")
    if cfg.dry_run:
        write_lines("Cyan", "DRY-RUN SESSION: no SSH session is opened and nothing is executed.",
                    "Each command only shows what a real run would do.", "")
    write_lines("Yellow", "EXPERIMENTAL - not fully supported or tested.",
                "Commands run as the firewall SSH user (admin) and CAN change configuration.",
                "Changes take effect immediately. There is no undo. You are responsible.")
    write_lines("Red", "EXECUTION AT YOUR OWN RISK.", "")
    if notice:
        write_lines("Yellow", f"! {notice}")
    blocked: list[str] = []
    if cfg.dry_run:
        write_lines("DarkGray", "Pre-check skipped (dry-run session).", "")
    else:
        targets = precheck(ctx, targets, cfg, blocked)
    if not targets:
        write_lines("Red", "All selected firewalls are offline or have errors. Nothing to run. Fix them on the "
                    "dashboard, then try again.")
        wait_enter()
        return
    names = ", ".join(clean(fw.name) for fw in targets)
    names = names if len(names) <= 300 else names[:297] + "..."
    sched = jobs.for_platform()
    while True:
        print(paint(f"  Targets ({len(targets)}): {names}\n", "White"))
        picked = read_fleet_command(len(targets), jobs_info(ctx, sched))
        if picked is None:
            return
        if isinstance(picked, str):
            if picked == "jobs":
                show_scheduled_jobs(ctx, cfg, sched)
            print()
            continue
        mode, label, command = picked
        flush_input(sys.stdin.fileno())  # extra pasted lines must not answer the next prompts
        if mode == "download":
            download_flow(ctx, targets, command, cfg, blocked)
            continue
        # Opt-in per run, default No: confirming on every firewall at once is the riskiest mode.
        yes = read_yes_no(
            '  Auto-yes: answer up to 3 y/n questions per firewall with yes, also "Are you sure?"?', False
        )
        when = read_run_time(sched)
        print()
        crit = critical_matches(mode, command)
        if cfg.dry_run:
            show_dry_run(targets, mode, command, yes, crit, cfg, blocked, when)
            write_lines("Cyan", "Dry-run session: nothing executed or scheduled. To execute, leave and open the fleet "
                        "command without dry run.", "")
            continue
        if when:
            write_lines("Yellow", f"About to SCHEDULE for {jobs.format_job_time(when)} on {len(targets)} "
                        f"firewall(s):  {label} > {command}",
                        "It runs unattended in the background. This screen stays free and may be closed.",
                        f"{sched.keep_on_hint()} Started more than {jobs.GRACE_MIN} min late = skipped.")
        else:
            write_lines("Yellow", f"About to run on {len(targets)} firewall(s):  {label} > {command}")
        if yes:
            write_lines("Red", f"AUTO-YES ON: y/n questions are answered yes on all {len(targets)} firewall(s).")
        if crit:
            write_lines("Red", "CRITICAL command detected - a second confirmation follows.")
        else:
            write_lines("DarkGray", f"No critical rule matched. {CRITICAL_LIMIT}")
        if not read_run("schedule it" if when else "execute", "executing", "schedule it" if when else "execute now",
                        partial(show_dry_run, targets, mode, command, yes, crit, cfg, blocked, when)):
            continue
        if crit:
            # Second, typed confirmation. The phrase contains the target count, so it cannot be typed on autopilot.
            critical_warning(crit, len(targets), yes)
            phrase = f"CONFIRM {len(targets)}"
            if read_fresh(f"  Type {phrase} to run it anyway (anything else = cancel)") != phrase:
                write_lines("Yellow", "Cancelled - critical command not confirmed.", "")
                continue
        if when:
            try:
                job = jobs.new_fleet_job(ctx.session.paths, sched, targets, mode, command, yes, crit, when,
                                         lambda job_id: job_argv(ctx, cfg, job_id), cfg.run_log,
                                         schedule_problem(sched))
            except ToolError as e:
                write_lines("Red", f"{e}", "")
                continue
            write_lines("Green", f"Scheduled for {jobs.format_job_time(when)} (job {job['Id'][:8]}). "
                        "Run more commands, or close this screen.")
            write_lines("DarkGray", f"Results: [3] Scheduled jobs, {cfg.run_log} and the per-firewall logs.", "")
            continue
        run_fleet(ctx, targets, mode, command, yes, crit, cfg, blocked)


def start_from_dashboard(ctx: Context, cfg: FleetConfig) -> None:
    """[X]: the dashboard itself stays monitor-only; commands are sent only from this screen after RUN."""
    write_title("Fleet command (EXPERIMENTAL)")
    write_lines("Yellow", "EXPERIMENTAL: runs ONE command of your choice on the selected firewalls.",
                "Commands run as admin and CAN change firewalls.", "")
    rows = list(ctx.scheduler.rows.values()) if ctx.scheduler else []
    if not rows:
        print("  No firewalls yet. Press [A] on the dashboard to add one.")
        wait_enter()
        return
    selected = read_fleet_selection([(r.fw, exec_block_reason(r.status, r.ssh, r.reason)) for r in rows])
    if not selected:
        print("  Nothing selected.")
        wait_enter()
        return
    dry = read_yes_no("  Start in dry-run mode first (no SSH session, nothing executed)?", True)
    fleet_session(ctx, selected, dataclasses.replace(cfg, dry_run=dry))


def start_standalone(ctx: Context, cfg: FleetConfig) -> None:
    """--fleet: select from all firewalls; the pre-check drops offline / failing ones."""
    firewalls = load_firewalls(ctx.session.paths)
    if not firewalls:
        raise ToolError("No firewalls yet. Add them on the dashboard first.")
    write_title("Fleet command - select firewalls")
    selected = read_fleet_selection([(fw, None) for fw in firewalls])
    if not selected:
        write_lines("Yellow", "No firewalls selected.")
        return
    fleet_session(ctx, selected, cfg)


# --- scheduled jobs ---

def schedule_problem(sched: jobs.JobScheduler) -> str | None:
    """The job runs these files later with nobody watching: others must not be able to change them."""
    try:
        risk = fsguard.tool_write_risk()
    except OSError as e:
        risk = f"Cannot read the permissions of the tool folder ({e})."
    if risk:
        return f"{risk} Nothing scheduled."
    return sched.problem()


def job_argv(ctx: Context, cfg: FleetConfig, job_id: str) -> list[str]:
    return [str(LAUNCHER), "--run-job", job_id, "--data-path", str(ctx.session.paths.root),
            "--log-path", str(cfg.log_dir), "--max-parallel", str(cfg.max_parallel), "--timeout", str(cfg.timeout),
            "--command-timeout", str(cfg.cmd_timeout)]


def jobs_info(ctx: Context, sched: jobs.JobScheduler) -> str:
    try:
        open_jobs = sorted((j for j in jobs.job_list(ctx.session.paths, sched) if j["Status"] == "Pending"),
                           key=jobs.job_utc)
    except (ToolError, OSError) as e:
        return f"cannot read: {e}"
    return f"{len(open_jobs)} pending, next {jobs.job_local_time(open_jobs[0])}" if open_jobs else "none pending"


def read_run_time(sched: jobs.JobScheduler) -> datetime | None:
    """None = run now, else the local time to schedule."""
    while True:
        text = read_fresh('  When? Enter = now, or "today HH:mm" / "tomorrow HH:mm" on this computer\'s clock '
                          "(e.g. tomorrow 02:00)")
        if not text:
            return None
        at, err = jobs.convert_schedule_time(text, datetime.now())
        if at is None:
            write_lines("Yellow", err or "")
            continue
        # Checked before RUN, not only after it: a blocked schedule must never turn into "Enter = now" by habit.
        why = schedule_problem(sched)
        if why:
            write_lines("Red", why)
            write_lines("Yellow", "Enter = run now instead, or fix it and enter the time again.")
            continue
        return at


def show_scheduled_jobs(ctx: Context, cfg: FleetConfig, sched: jobs.JobScheduler) -> None:
    paths = ctx.session.paths
    while True:
        all_jobs = jobs.job_list(paths, sched)
        open_jobs = sorted((j for j in all_jobs if j["Status"] in ("Pending", "Running")), key=jobs.job_utc)
        past = sorted((j for j in all_jobs if j["Status"] not in ("Pending", "Running")), key=jobs.job_utc,
                      reverse=True)[:10]
        listed = open_jobs + past
        print(paint(f"\n  Scheduled jobs (clock now: {jobs.format_job_time(datetime.now())})", "White"))
        if not listed:
            write_lines("DarkGray", "None.")
            write_lines("Cyan", SCHEDULE_HINT, "")
            return
        width, _ = size()
        for i, j in enumerate(listed, 1):
            status = j["Status"]
            color = {"Pending": "Cyan", "Running": "Yellow", "Cancelled": "DarkGray"}.get(status, "Red")
            if status == "Done":
                color = "Red" if re.search(r"FAILED [1-9]", str(j["Result"])) else "Green"
            print(" " + fit(i, 4) + fit(jobs.job_local_time(j), 22) + paint(fit(status, 12), color)
                  + fit(f"{MODES[j['Mode']]} > {j['Command']}", max(10, width - 39)))
            flags = (" | AUTO-YES" if j["AnswerYes"] else "") + (" | CRITICAL" if j["Critical"] else "")
            names = ", ".join(str(n) for n in j["TargetNames"])
            print(paint(fit(f"      {len(j['FirewallIds'])} firewall(s): {names}{flags}", width), "DarkGray"))
            if j["Result"]:
                print(paint(fit(f"      {j['Result']}", width), color))
        write_lines("DarkGray", f"Details: {cfg.run_log} and the per-firewall logs.")
        write_lines("Cyan", SCHEDULE_HINT)
        pending = [str(i) for i, j in enumerate(listed, 1) if j["Status"] == "Pending"]
        if not pending:
            wait_enter("Press Enter to go back")
            return
        allowed = frozenset(pending)
        n = read_valid("  Cancel a Pending job: number (Enter = back)", allowed.__contains__,
                       "Enter the number of a Pending job, or Enter to go back.")
        if not n:
            return
        j = listed[int(n) - 1]
        write_lines("Yellow", f"Job {n}: {jobs.job_local_time(j)}  {MODES[j['Mode']]} > {j['Command']}  "
                    f"({len(j['FirewallIds'])} firewall(s))")
        if read_yes_no("  Cancel this job?", False):
            msg = jobs.cancel_job(paths, sched, j, cfg.run_log)
            write_lines("Green" if msg.startswith("Cancelled") else "Red", msg)


def run_scheduled_job(ctx: Context, cfg: FleetConfig, job_id: str) -> int:
    """Unattended (--run-job): no prompts, no terminal. The job file, fleet-runs.log and the exit code carry the
    result. Port of Invoke-ScheduledJob."""
    paths = ctx.session.paths
    sched = jobs.for_platform()
    job = jobs.read_job(paths, job_id)
    if job is None:
        exists = jobs.job_path(paths, job_id).exists()
        raise ToolError(
            f"Scheduled job file {jobs.job_path(paths, job_id)} is invalid (edited by hand?). Nothing sent."
            if exists else f"Scheduled job {job_id} not found (deleted?). Nothing sent."
        )
    init_log_dir(cfg.log_dir)
    label = MODES[job["Mode"]]
    note = f"job {job['Id'][:8]} for {jobs.job_local_time(job)}, set {job['Created']} by {job['CreatedBy']}"
    head = [f"{label} > {job['Command']}", f"SCHEDULED ({note})"]
    now_utc = datetime.now(timezone.utc)
    skip = jobs.skip_reason(job, now_utc)
    if skip:
        if skip.startswith("MISSED"):
            late = int((now_utc - jobs.job_utc(job)).total_seconds() / 60)
            jobs.set_job_state(paths, job, "Missed",
                               f"Started {late} min late (computer off, asleep or user logged off). Nothing sent.")
        run_log_entry(cfg.run_log, head, [skip, "nothing sent"])
        if job["Status"] != "Pending":
            sched.finished(job_id)
        return 0
    try:
        jobs.set_job_state(paths, job, "Running", "")
        new = jobs.unconfirmed_critical(job)
        if new:
            raise ToolError(f"Critical command check now matches something not confirmed when scheduling: "
                            f"{'; '.join(new)}. Nothing sent.")
        if not key_present(paths, ctx.store):
            raise ToolError("No SSH Manager key found. Nothing sent.")
        ctx.key_info = check_key_health(paths, ctx.store)
        by_id = {fw.id: fw for fw in load_firewalls(paths)}
        blocked: list[str] = []
        targets = []
        for fw_id in job["FirewallIds"]:
            if fw_id in by_id:
                targets.append(by_id[fw_id])
            else:
                blocked.append(f"firewall Id {fw_id}: removed from the SSH Manager after scheduling")
        if targets:
            targets = precheck(ctx, targets, cfg, blocked)
        if not targets:
            run_log_entry(cfg.run_log, head, ["no target passed the pre-check", "nothing sent"],
                          [f"     BLOCKED (pre-check)  {b}" for b in blocked])
            jobs.set_job_state(paths, job, "Error",
                               f"No target passed the pre-check: {'; '.join(blocked)}. Nothing sent.")
            return 1
        done = run_fleet(ctx, targets, job["Mode"], job["Command"], bool(job["AnswerYes"]),
                         critical_matches(job["Mode"], job["Command"]), cfg, blocked, job_note=note)
        extra = f"  BLOCKED {len(blocked)} (pre-check, not run)" if blocked else ""
        jobs.set_job_state(paths, job, "Done", done + extra)
        return 0 if done.endswith("FAILED 0") and not blocked else 1
    except Exception as e:
        fresh = jobs.read_job(paths, job_id)
        if fresh and fresh["Status"] in ("Pending", "Running"):
            jobs.set_job_state(paths, fresh, "Error", str(e))
        run_log_entry(cfg.run_log, [f"scheduled job {job_id}", f"ERROR: {e}"])
        raise
    finally:
        sched.finished(job_id)
