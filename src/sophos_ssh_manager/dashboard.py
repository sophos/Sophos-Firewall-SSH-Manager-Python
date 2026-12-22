"""The monitor-only dashboard: one live row per firewall, problems first, paged, driven by single keys.

Port of Show-Dashboard, Format-Interval, Format-Age, Invoke-Screen and the main loop. Rendering is a pure
function (render) so it can be tested without a terminal.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from . import APP_NAME, __version__, fleetui, screens
from .checks import CheckResult, record_full_result, run_check
from .clock import steady
from .commands import session_opener
from .errors import ToolError
from .fleet import init_log_dir, who
from .history import HISTORY_FILE, History
from .scheduler import Config, Events, Row, Scheduler
from .screens import Context, format_ha
from .store import Firewall, format_host_port, load_firewalls
from .term import Terminal, fit, paint, size

RANK = {"FAIL": 0, "WARN": 1, "PENDING": 2, "OK": 3}
STATUS_COLOR = {"FAIL": "Red", "WARN": "Yellow", "OK": "Green"}
MENU = (" [A] Add  [D] Remove  [R] Recheck all  [T] Trust host key  [K] Public key  [H] Guide  "
        "[X] Fleet cmd (exp.)  [Q] Quit")


def format_interval(seconds: int) -> str:
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    return f"{seconds // 60}m" if seconds % 60 == 0 else f"{seconds}s"


def format_age(when: float | None, now: float) -> str:
    """when, now: steady-clock seconds."""
    if when is None:
        return "never"
    s = max(0, int(now - when))
    return f"{s}s ago" if s < 120 else f"{s // 60}m ago" if s < 7200 else f"{s // 3600}h ago"


def paint_clipped(segments: list[tuple[str, str]], width: int) -> str:
    """Colored segments cut to `width` columns in total. The fixed columns alone are wider than a narrow
    window; a longer line would wrap and push the redraw out of place."""
    out, left = "", width
    for i, (text, color) in enumerate(segments):
        if left <= 0:
            break
        more = any(t for t, _ in segments[i + 1 :])
        # '~' marks a cut row, also when the cut falls exactly on a column boundary.
        part = text if len(text) < left or (len(text) == left and not more) else text[: max(0, left - 1)] + "~"
        out += paint(part, color)
        left -= len(part)
    return out


MIN_DETAIL_WIDTH = 20


def dashboard_columns(width: int, firewalls: list[Firewall]) -> dict[str, int]:
    """NAME and HOST:PORT get 30 each, enough for most FQDNs. With both at 30, a 120-column window has no room
    for DETAIL and the rows would be cut: there, first give back what no entry uses, then cut HOST:PORT before
    NAME."""
    # '#' grows with the row count: a 3-digit number in a width of 3 runs into STATE ("200OK").
    cw = {"#": max(3, len(str(len(firewalls))) + 1), "STATE": 8, "NAME": 30, "HOST:PORT": 30, "SSH": 9, "HA": 15,
          "LAT": 7, "CHECKED": 9}
    used = {"NAME": max((len(f.name) + 1 for f in firewalls), default=0),
            "HOST:PORT": max((len(format_host_port(f)) + 1 for f in firewalls), default=0)}
    short = MIN_DETAIL_WIDTH + 1 + sum(cw.values()) - width
    for floor in ({k: max(18, v) for k, v in used.items()}, {"NAME": 18, "HOST:PORT": 18}):
        for k in ("HOST:PORT", "NAME"):
            cut = max(0, min(short, cw[k] - floor[k]))
            cw[k] -= cut
            short -= cut
    return cw


@dataclass
class View:
    """What the dashboard shows besides the rows; page and page_count are updated by render."""

    header: str = ""
    page: int = 0
    page_count: int = 1
    notices: list[str] = field(default_factory=list)
    events: list[str] = field(default_factory=list)
    flash: str | None = None


def render(rows: list[Row], view: View, width: int, height: int, now: datetime, steady_now: float) -> list[str]:
    """All lines of one dashboard frame, at most `height`, each exactly `width` columns of text. now: wall clock for
    the header; steady_now: the steady clock the row ages are measured on."""
    rows = sorted(rows, key=lambda r: (RANK.get(r.status, 0), r.fw.name))
    counts = {k: sum(1 for r in rows if r.status == k) for k in RANK}
    lines: list[str] = []

    def add(text: str, color: str = "Gray") -> None:
        lines.append(paint(fit(text, width), color))

    add(f" {APP_NAME} {__version__}   {now:%Y-%m-%d %H:%M:%S}   Firewalls: {len(rows)}   "
        f"FAIL {counts['FAIL']}  WARN {counts['WARN']}  OK {counts['OK']}", "Cyan")
    add(view.header, "DarkGray")
    add("-" * width, "DarkGray")
    cw = dashboard_columns(width, [r.fw for r in rows])
    detail_w = max(10, width - 1 - sum(cw.values()))
    add(" " + "".join(fit(k, w) for k, w in cw.items()) + "DETAIL / UPTIME", "White")  # fit() clips it

    max_rows = max(1, height - 7 - len(view.notices) - len(view.events) - int(bool(view.flash)))
    # Numbers run over all pages, so [D] and [T] can pick a firewall that is not on the current page.
    for i, r in enumerate(rows, 1):
        r.index = i
    view.page_count = max(1, -(-len(rows) // max_rows))
    view.page = max(0, min(view.page, view.page_count - 1))
    first = view.page * max_rows
    for r in rows[first : first + max_rows]:
        color = STATUS_COLOR.get(r.status, "DarkGray")
        lat = f"{r.latency_ms}ms" if r.latency_ms is not None else "-"
        if r.status == "OK":
            parts = (r.reason, r.uptime, r.firmware or "", f"login {format_age(r.last_ssh, steady_now)}")
            detail = " | ".join(x for x in parts if x)
        elif r.status == "FAIL" and r.last_ok:
            detail = f"{r.reason} (last OK {format_age(r.last_ok, steady_now)})"
        else:
            detail = r.reason
        lines.append(paint_clipped([
            (" " + fit(r.index, cw["#"]), "Gray"),
            (fit(r.status, cw["STATE"]), color),
            (fit(r.fw.name, cw["NAME"]) + fit(format_host_port(r.fw), cw["HOST:PORT"]), "Gray"),
            (fit(r.ssh, cw["SSH"]), color),
            (fit(format_ha(r.fw, r.ha_state), cw["HA"]), "Yellow" if r.standalone_since is not None else "Cyan"),
            (fit(lat, cw["LAT"]) + fit(format_age(r.last_check, steady_now), cw["CHECKED"]), "Gray"),
            (fit(detail, detail_w), "Gray" if r.status == "OK" else color),
        ], width))
    if not rows:
        add("   No firewalls yet. Press [A] to add one, [H] for the setup guide.", "Yellow")
    if view.page_count > 1:
        last = min(len(rows), first + max_rows)
        add(f"   Page {view.page + 1}/{view.page_count}  (rows {first + 1}-{last} of {len(rows)})   "
            "[PgDn/->] next  [PgUp/<-] previous  [Home] first", "Cyan")
    add("-" * width, "DarkGray")
    add(MENU, "Cyan")
    if view.flash:
        add(f" ! {view.flash}", "Green")
    for n in [*view.notices, *view.events]:
        add(f" ! {n}", "Yellow")
    return lines


class Dashboard:
    def __init__(self, ctx: Context, cfg: Config, notices: list[str], fleet: fleetui.FleetConfig) -> None:
        self.ctx = ctx
        self.cfg = cfg
        self.fleet = fleet
        self.events = Events()
        self.history = self._open_history(fleet.log_dir, notices)
        paths = ctx.session.paths

        def check(fw: Firewall, mode: str) -> CheckResult:
            opener = session_opener(ctx.session, fw, cfg.timeout) if mode == "full" else None
            return run_check(fw.host, fw.port, mode, cfg.timeout, opener)

        self.scheduler = Scheduler(cfg, check, lambda fw, r: record_full_result(paths, fw, r), self.events,
                                   self.history.status if self.history else None)
        ctx.scheduler = self.scheduler
        info = ctx.key_info
        major, minor = ctx.session.ssh_version
        self.view = View(
            header=(f" Key: {info.label if info else '-'} {info.fingerprint if info else ''}   Checks: TCP every "
                    f"{format_interval(cfg.probe_interval)}, SSH login every {format_interval(cfg.ssh_interval)}   "
                    f"OpenSSH {major}.{minor}"),
            notices=notices,
        )
        self._flash_until: float | None = None  # steady clock

    def _open_history(self, log_dir: Path, notices: list[str]) -> History | None:
        """A log folder that cannot be made owner-only turns the history off; monitoring still starts."""
        try:
            fixed = init_log_dir(log_dir)
        except (ToolError, OSError) as e:
            notices.append(f"History log off - {e}")
            return None
        if fixed:
            notices.append(fixed)
        history = History(log_dir / HISTORY_FILE, lambda text: self.events.add(text, log=False))
        self.events.sink = history.write
        return history

    def _sync(self) -> None:
        try:
            self.scheduler.sync(load_firewalls(self.ctx.session.paths))
        except (ToolError, OSError) as e:
            self.events.add(f"Firewall list not reloaded - {e}")

    def _flash(self, text: str, seconds: int = 5) -> None:
        self.view.flash, self._flash_until = text, steady() + seconds

    def draw(self, term: Terminal) -> None:
        steady_now = steady()
        if self._flash_until is not None and steady_now >= self._flash_until:
            self.view.flash = self._flash_until = None
        self.view.events = self.events.items
        width, height = size()
        term.draw(render(list(self.scheduler.rows.values()), self.view, width, height, datetime.now(), steady_now))

    def screen(self, term: Terminal, action: Callable[[], None]) -> None:
        """A text screen in normal line mode; errors and Ctrl+C end only the screen, never monitoring."""
        with term.cooked():
            try:
                action()
            except (KeyboardInterrupt, EOFError):
                print("\n  Cancelled.")
                time.sleep(0.6)
            except (ToolError, OSError) as e:
                screens.write_lines("Red", f"Error: {e}", "Nothing was changed on any firewall.")
                try:
                    screens.wait_enter()
                except (KeyboardInterrupt, EOFError):
                    pass
        self._sync()

    def handle(self, term: Terminal, key: str) -> bool:
        """Returns False to quit."""
        k = key.lower() if len(key) == 1 else key
        ctx = self.ctx
        actions: dict[str, Callable[[], None]] = {
            "a": lambda: screens.add_firewall_interactive(ctx),
            "d": lambda: screens.remove_firewall_interactive(ctx),
            "k": lambda: screens.show_public_key(ctx),
            "t": lambda: screens.approve_host_key_interactive(ctx),
            "h": lambda: screens.start_onboarding(ctx),
            "x": lambda: fleetui.start_from_dashboard(ctx, self.fleet),
        }
        if k == "q":
            return False
        if k in actions:
            self.screen(term, actions[k])
        elif k in ("PageDown", "Right", "Down"):
            self.view.page = min(self.view.page + 1, self.view.page_count - 1)
        elif k in ("PageUp", "Left", "Up"):
            self.view.page = max(self.view.page - 1, 0)
        elif k == "Home":
            self.view.page = 0
        elif k == "r":
            self.scheduler.recheck_all()
            self._flash(f"Recheck started for {len(self.scheduler.rows)} firewall(s).")
        return True

    def run(self) -> None:
        self._sync()
        if self.history:
            cfg = self.cfg
            self.history.write(
                f"==== Dashboard started | v{__version__} | {len(self.scheduler.rows)} firewall(s) | TCP every "
                f"{format_interval(cfg.probe_interval)}, SSH login every {format_interval(cfg.ssh_interval)} | {who()}")
        try:
            with Terminal() as term:
                last_draw = 0.0
                while True:
                    if self.scheduler.update() or time.monotonic() - last_draw >= 1.0:
                        self.draw(term)
                        last_draw = time.monotonic()
                    key = term.read_key(0.1)
                    while key is not None:
                        if not self.handle(term, key):
                            return
                        last_draw = 0.0
                        key = term.read_key(0)
        finally:
            self.scheduler.stop()
            if self.history:
                self.history.write("==== Dashboard stopped")
