"""macOS scheduler for one-shot fleet jobs (decision D3): a LaunchAgent per job in ~/Library/LaunchAgents.

Runs only while the user is logged in to the desktop session: the key passphrase is in the login keychain,
which must be unlocked, and no password is stored anywhere. Not used: at (disabled by default), cron.
"""

from __future__ import annotations

import os
import plistlib
from datetime import datetime
from pathlib import Path

from .errors import ToolError
from .fsguard import TOOL_DIR, write_private_file
from .jobs import JobScheduler
from .native import last_line, run_native

LAUNCHCTL = "/bin/launchctl"
LABEL_PREFIX = "local.sophos-ssh-manager.job."
# Privacy-protected folders (TCC): a background job may not read them, so a tool kept there cannot start.
_PROTECTED = ("Downloads", "Desktop", "Documents", "Library/Mobile Documents")


def label(job_id: str) -> str:
    return LABEL_PREFIX + job_id


def plist_bytes(job_id: str, at: datetime, argv: list[str], err_log: Path) -> bytes:
    """StartCalendarInterval fires every year on that date: the run marks the job Done, so a later start only
    logs "job is Done", and the plist is removed after the run anyway."""
    return plistlib.dumps({
        "Label": label(job_id),
        "ProgramArguments": argv,
        "StartCalendarInterval": {"Month": at.month, "Day": at.day, "Hour": at.hour, "Minute": at.minute},
        "RunAtLoad": False,
        "StandardOutPath": "/dev/null",
        "StandardErrorPath": str(err_log),
        "ProcessType": "Standard",
    })


def protected_location(tool_dir: Path, home: Path) -> str | None:
    for name in _PROTECTED:
        folder = home / name
        if tool_dir == folder or folder in tool_dir.parents:
            return str(folder)
    return None


class LaunchdScheduler(JobScheduler):
    name = "launchd"

    def __init__(self, agents_dir: Path | None = None, tool_dir: Path | None = None) -> None:
        self.agents_dir = agents_dir or Path.home() / "Library" / "LaunchAgents"
        self.tool_dir = tool_dir or TOOL_DIR
        self.domain = f"gui/{os.getuid()}"

    def plist_path(self, job_id: str) -> Path:
        return self.agents_dir / f"{label(job_id)}.plist"

    def problem(self) -> str | None:
        where = protected_location(self.tool_dir, Path.home())
        if where:
            return (f"The tool is in {where}. macOS protects that folder from background jobs, so a scheduled run "
                    f"could not start. Move the folder {self.tool_dir} to e.g. ~/Tools, then schedule again. "
                    "Nothing scheduled.")
        if run_native(LAUNCHCTL, ["print", self.domain]).exit != 0:
            return ("Scheduled runs need a logged-in desktop session (launchd domain gui). Over SSH without a desktop "
                    "login they cannot start. Nothing scheduled.")
        return None

    def keep_on_hint(self) -> str:
        return "Keep this Mac on and stay logged in (locked is fine)."

    def register(self, job_id: str, at: datetime, argv: list[str], err_log: Path) -> None:
        self.agents_dir.mkdir(parents=True, exist_ok=True)
        path = self.plist_path(job_id)
        write_private_file(path, plist_bytes(job_id, at, argv, err_log).decode("utf-8"))
        r = run_native(LAUNCHCTL, ["bootstrap", self.domain, str(path)])
        if r.exit != 0:
            path.unlink(missing_ok=True)
            raise ToolError(f"launchctl bootstrap failed: {last_line(r.err) or f'exit {r.exit}'}")

    def remove(self, job_id: str) -> None:
        run_native(LAUNCHCTL, ["bootout", f"{self.domain}/{label(job_id)}"])
        self.plist_path(job_id).unlink(missing_ok=True)

    def finished(self, job_id: str) -> None:
        # Not bootout: launchd would end this very process. Without the plist it is not loaded again at the
        # next login; the job list unloads the rest once the run is over.
        self.plist_path(job_id).unlink(missing_ok=True)

    def is_running(self, job_id: str) -> bool:
        r = run_native(LAUNCHCTL, ["print", f"{self.domain}/{label(job_id)}"])
        return r.exit == 0 and "state = running" in r.out
