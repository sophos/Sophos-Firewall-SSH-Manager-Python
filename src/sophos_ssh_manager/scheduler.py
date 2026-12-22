"""When each firewall is checked, and what the dashboard row shows afterwards.

Port of New-RowState, Sync-State, Update-Checks, Update-StandaloneWindow, Stop-AllChecks and the dashboard
events. Checks run in a thread pool; results are collected in the main thread, which alone changes rows and
writes firewalls.json. Due times and ages are steady-clock seconds (clock.steady), so a wall clock jump
(NTP step, snapshot restore, daylight saving) neither holds nor rushes the checks.
"""

from __future__ import annotations

import math
import threading
from collections.abc import Callable, Iterable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime

from .checks import CheckResult
from .clock import steady
from .engine import kill_all_sessions
from .store import Firewall


@dataclass(frozen=True)
class Config:
    probe_interval: int = 7200  # DNS + TCP, no login
    ssh_interval: int = 7200  # full check: key login + Advanced Shell + uptime, logged on the firewall
    ha_rescan: int = 180  # full check interval while an HA cluster runs Standalone
    ha_give_up: int = 900  # how long to wait for the HA peer before flagging Standalone as WARN
    max_parallel: int = 8
    timeout: int = 10


class Events:
    """Dashboard runtime events, newest `limit` kept; each is also passed to `sink` (the history log)."""

    def __init__(self, limit: int = 5, sink: Callable[[str], None] | None = None) -> None:
        self.limit = limit
        self.items: list[str] = []
        self.sink = sink

    def add(self, text: str, now: datetime | None = None, log: bool = True) -> None:
        """log=False: shown only. For a history log error, which must not be written to that log again."""
        self.items.append(f"{(now or datetime.now()):%Y-%m-%d %H:%M} {text}")
        del self.items[: max(0, len(self.items) - self.limit)]
        if log and self.sink:
            self.sink(text)


@dataclass
class Row:
    """Due times and last_* / standalone_since: steady-clock seconds."""

    fw: Firewall
    next_probe: float
    next_ssh: float
    status: str = "PENDING"
    ssh: str = "..."
    ssh_before_check: str = ""  # what "checking" covers, for on_change
    reason: str = "Waiting for first check"
    uptime: str = ""
    latency_ms: int | None = None
    firmware: str | None = None
    model: str | None = None
    ha_state: str | None = None
    standalone_since: float | None = None
    last_ssh: float | None = None
    last_check: float | None = None
    last_ok: float | None = None
    net_down: bool = False
    job: Future[CheckResult] | None = None
    job_mode: str = ""
    # Set by the worker once it really starts: a job queued behind max_parallel is not "checking" yet.
    started: threading.Event = field(default_factory=threading.Event)
    index: int = 0


def crash_result(e: BaseException) -> CheckResult:
    return CheckResult(
        status="FAIL", ssh="Error",
        reason=f"Worker crashed: {e}. Press [R] to retry; report it on GitHub if it repeats.",
    )


def update_standalone_window(row: Row, r: CheckResult, now: float, cfg: Config, events: Events) -> int:
    """HA cluster running Standalone (peer missing): rescan every ha_rescan seconds and give it ha_give_up to
    re-form; then flag WARN and fall back to the normal interval. Returns seconds until the next full check."""
    logged_in = r.ssh in ("Shell OK", "Login OK")
    if not (logged_in and "Standalone" in (r.ha_state, r.ha_role)):
        if logged_in and row.standalone_since is not None:
            minutes = int((now - row.standalone_since) / 60)
            events.add(f"{row.fw.name}: OK - HA peer back after {minutes}m (cluster re-formed).")
            row.standalone_since = None
        return cfg.ssh_interval
    if row.standalone_since is None:
        row.standalone_since = now
    age = now - row.standalone_since
    age_m, lim_m = math.floor(age / 60), int(cfg.ha_give_up / 60)
    if age < cfg.ha_give_up:
        note = f"HA peer missing - waiting up to {lim_m}m for it to rejoin ({age_m}m so far)"
        r.reason = f"{note}; {r.reason}" if r.reason else note
        return cfg.ha_rescan
    if r.status != "FAIL":
        r.status = "WARN"
    r.reason = (
        f"HA cluster Standalone for {age_m}m - peer did not rejoin within {lim_m}m, no redundancy. "
        f"Check System services > High availability. {r.reason}"
    ).rstrip()
    return cfg.ssh_interval


class Scheduler:
    def __init__(
        self,
        cfg: Config,
        check: Callable[[Firewall, str], CheckResult],
        record: Callable[[Firewall, CheckResult], str | None],
        events: Events,
        on_change: Callable[[Row, str, str, float], None] | None = None,
    ) -> None:
        """check(fw, mode) runs in a worker thread; record(fw, result) runs in the caller's thread after a
        full check (HA bookkeeping, saving) and returns an event line, if any. on_change(row, old status,
        old ssh, now) runs in the caller's thread when a result changed the row's status or ssh column."""
        self.cfg = cfg
        self.check = check
        self.record = record
        self.events = events
        self.on_change = on_change
        self.rows: dict[str, Row] = {}
        self.pool = ThreadPoolExecutor(cfg.max_parallel, thread_name_prefix="check")

    def sync(self, firewalls: Iterable[Firewall], now: float | None = None) -> None:
        now = steady() if now is None else now
        fws = list(firewalls)
        ids = {fw.id for fw in fws}
        for fw_id in [i for i in self.rows if i not in ids]:
            del self.rows[fw_id]
        for fw in fws:
            if fw.id in self.rows:
                self.rows[fw.id].fw = fw
            else:
                self.rows[fw.id] = Row(fw=fw, next_probe=now, next_ssh=now)

    def recheck_all(self, now: float | None = None) -> None:
        now = steady() if now is None else now
        for row in self.rows.values():
            row.next_ssh, row.net_down = now, False

    def _start(self, row: Row, mode: str) -> None:
        row.started = threading.Event()

        def work(fw: Firewall = row.fw, started: threading.Event = row.started) -> CheckResult:
            started.set()
            return self.check(fw, mode)

        row.job, row.job_mode = self.pool.submit(work), mode

    def update(self, now: float | None = None) -> bool:
        """Collects finished checks, starts due ones. Returns True when a row changed."""
        now = steady() if now is None else now
        changed = False
        # At most 2x max_parallel in flight: the pool runs max_parallel at once, the rest keeps it fed.
        slots = 2 * self.cfg.max_parallel - sum(1 for r in self.rows.values() if r.job and not r.job.done())
        for row in self.rows.values():
            job = row.job
            if job and job.done():
                row.job, changed = None, True
                before = (row.status, row.ssh_before_check if row.ssh == "checking" else row.ssh)
                try:
                    res = job.result()
                except Exception as e:  # noqa: BLE001 - any crash becomes a row status
                    res = crash_result(e)
                row.last_check = now
                row.next_probe = now + self.cfg.probe_interval
                if row.job_mode == "probe":
                    if res.status != "UP":
                        row.net_down, row.status, row.ssh = True, "FAIL", "-"
                        row.reason, row.latency_ms = res.reason, None
                    else:
                        row.latency_ms = res.latency_ms
                        if row.net_down:  # recovered -> verify login now
                            row.net_down, row.next_ssh = False, now
                else:
                    event = self.record(row.fw, res)
                    if event:
                        self.events.add(event)
                    if res.firmware:
                        row.firmware, row.model = res.firmware, res.model
                    row.ha_state = res.ha_state
                    row.next_ssh = now + update_standalone_window(row, res, now, self.cfg, self.events)
                    row.status, row.ssh, row.reason, row.latency_ms = res.status, res.ssh, res.reason, res.latency_ms
                    if res.uptime:
                        row.uptime = res.uptime
                    row.last_ssh = now
                    row.net_down = res.status == "FAIL" and res.ssh == "-"
                    if res.status == "OK":
                        row.last_ok = now
                if self.on_change and (row.status, row.ssh) != before:
                    self.on_change(row, *before, now)
            elif job and row.job_mode == "full" and row.started.is_set() and row.ssh != "checking":
                # Queued rows keep their last state until a worker is free.
                row.ssh_before_check, row.ssh, changed = row.ssh, "checking", True
            if not row.job and slots > 0:
                mode = "full" if now >= row.next_ssh and not row.net_down else "probe" if now >= row.next_probe else ""
                if mode:
                    self._start(row, mode)
                    slots -= 1
        return changed

    def stop(self) -> None:
        for row in self.rows.values():
            if row.job:
                row.job.cancel()
        self.pool.shutdown(wait=False, cancel_futures=True)
        kill_all_sessions()
