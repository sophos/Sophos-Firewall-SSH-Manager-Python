"""Linux scheduler for one-shot fleet jobs (decision D3): a transient systemd user timer per job
(systemd-run --user --on-calendar). Needs a running user manager: logged in, or `loginctl enable-linger`.
Without lingering, systemd stops the user manager and its timers when the last session ends (an SSH session too).
Not used: at (atd often missing), cron (not one-shot).

Tested on Ubuntu 26.04 (systemd 259) with a real scheduled job against SFOS 23.
"""

from __future__ import annotations

import os
import pwd
import re
from datetime import datetime
from pathlib import Path

from .errors import ToolError
from .jobs import JobScheduler
from .native import last_line, run_native

SYSTEMD_RUN = "/usr/bin/systemd-run"
SYSTEMCTL = "/usr/bin/systemctl"
UNIT_PREFIX = "sophos-ssh-manager-job-"
# systemd-logind keeps one empty file per user with lingering enabled: readable without a tool call.
LINGER_DIR = Path("/var/lib/systemd/linger")


def lingering(user: str, linger_dir: Path | None = None) -> bool:
    try:
        return ((linger_dir or LINGER_DIR) / user).is_file()
    except OSError:
        return False


def unit(job_id: str) -> str:
    return UNIT_PREFIX + job_id


# systemd expands $VAR / ${VAR} in the command (systemd-run --expand-environment, default since systemd 254) and
# %-specifiers in unit settings: a tool, data or log path with these characters would run or write elsewhere.
_SYSTEMD_UNSAFE_RX = re.compile(r"[\"\\%$\x00-\x1f\x7f]", re.ASCII)


def systemd_run_args(job_id: str, at: datetime, argv: list[str], err_log: Path) -> list[str]:
    for value in (*argv, str(err_log)):
        if _SYSTEMD_UNSAFE_RX.search(value):
            raise ToolError(
                f"The path {value!r} contains a character systemd would interpret (\" \\ % $ or a control "
                "character). Move the tool or use another --log-path."
            )
    return [
        "--user", f"--unit={unit(job_id)}", f"--on-calendar={at:%Y-%m-%d %H:%M:00}",
        "--timer-property=AccuracySec=1s", "--collect",
        # Like the launchd job: the run writes its own logs. Default stdout would copy the firewall output into
        # the user journal, which adm / systemd-journal group members can read.
        "--property=StandardOutput=null", f"--property=StandardError=append:{err_log}",
        "--", *argv,
    ]


class SystemdScheduler(JobScheduler):
    name = "systemd"

    def problem(self) -> str | None:
        if not (os.path.isfile(SYSTEMD_RUN) and os.path.isfile(SYSTEMCTL)):
            return "Scheduled runs need systemd (systemd-run). Nothing scheduled."
        if run_native(SYSTEMCTL, ["--user", "show-environment"]).exit != 0:
            return ("No systemd user manager is running for you. Log in, or enable it once with "
                    "`loginctl enable-linger $USER`. Nothing scheduled.")
        return None

    def keep_on_hint(self) -> str:
        if lingering(pwd.getpwuid(os.getuid()).pw_name):
            return "Keep this computer on (lingering is enabled: logging out is fine)."
        return ("Keep this computer on and stay logged in: without lingering, systemd drops the job when your last "
                "session ends, an SSH session too. To allow logging out, run once: loginctl enable-linger $USER.")

    def register(self, job_id: str, at: datetime, argv: list[str], err_log: Path) -> None:
        r = run_native(SYSTEMD_RUN, systemd_run_args(job_id, at, argv, err_log))
        if r.exit != 0:
            raise ToolError(f"systemd-run failed: {last_line(r.err) or f'exit {r.exit}'}")

    def remove(self, job_id: str) -> None:
        run_native(SYSTEMCTL, ["--user", "stop", f"{unit(job_id)}.timer"])

    def finished(self, job_id: str) -> None:
        # The transient timer elapsed and --collect removes the units after the run.
        return

    def is_running(self, job_id: str) -> bool:
        r = run_native(SYSTEMCTL, ["--user", "is-active", f"{unit(job_id)}.service"])
        return r.out.strip() == "active"
