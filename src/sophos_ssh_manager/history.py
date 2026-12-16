"""Dashboard history: <log folder>/dashboard-history.log, one line per status change of a firewall, plus dashboard
start / stop and the dashboard events (HA failover, peer back, ...).

The dashboard shows only the current state and the last few events. On a monitoring host that runs for days, a
FAIL at night that recovered by morning would leave no trace; this file keeps it. Owner-only like the fleet logs
(it names firewalls and failure reasons). Rotated at max_bytes, one older file (.1) is kept. A write error never
ends monitoring: it is shown once as a dashboard event, and writing is retried with the next line.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

from .fleet import append_log, stamp
from .scheduler import Row
from .store import format_host_port
from .term import clean

HISTORY_FILE = "dashboard-history.log"
MAX_BYTES = 5 * 1024 * 1024


def format_duration(seconds: float) -> str:
    s = max(0, int(seconds))
    if s < 120:
        return f"{s}s"
    if s < 7200:
        return f"{s // 60}m"
    if s < 172800:
        return f"{s // 3600}h {s % 3600 // 60:02d}m"
    return f"{s // 86400}d {s % 86400 // 3600:02d}h"


class History:
    def __init__(self, path: Path, report: Callable[[str], None], max_bytes: int = MAX_BYTES) -> None:
        """report(text): shows a write error on the dashboard (never through this log)."""
        self.path = path
        self.report = report
        self.max_bytes = max_bytes
        self._since: dict[str, float] = {}  # firewall Id -> steady time of its last logged change
        self._failing = False

    def write(self, text: str) -> None:
        # One line per entry: firewall text (reasons, names) must not split or fake a line, nor drive a terminal.
        line = f"{stamp()} | {clean(text)}"
        try:
            self._rotate()
            append_log(self.path, [line])
        except OSError as e:
            if not self._failing:
                self._failing = True
                self.report(f"History log not written ({self.path}) - {e.strerror or e}")
            return
        self._failing = False

    def _rotate(self) -> None:
        try:
            size = os.stat(self.path, follow_symlinks=False).st_size
        except FileNotFoundError:
            return
        if size >= self.max_bytes:
            os.replace(self.path, self.path.with_name(self.path.name + ".1"))

    def status(self, row: Row, old_status: str, old_ssh: str, now: float) -> None:
        """Scheduler on_change hook: the row's status or ssh column changed (now: steady clock)."""
        since = self._since.get(row.fw.id)
        self._since[row.fw.id] = now
        if old_status == "PENDING":
            was = "first check"
        else:
            was = f"was {old_status}/{old_ssh}" + (f" for {format_duration(now - since)}" if since is not None else "")
        detail = " | ".join(x for x in (row.uptime, row.firmware or "") if x) if row.status == "OK" else row.reason
        self.write(f"{row.status:<4} | {row.fw.name} [{format_host_port(row.fw)}] | SSH {row.ssh} | {was} | {detail}")
