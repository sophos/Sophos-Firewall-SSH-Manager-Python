"""Scheduled one-shot fleet commands: job files, states, time input, list, cancel and the unattended run.

Port of the "Scheduled jobs" section of SophosFleetExec.ps1. Same job JSON as the Windows edition. The OS part
(launchd on macOS, systemd user timers on Linux; decision D3) lives in jobsched_darwin / jobsched_linux.
"""

from __future__ import annotations

import json
import re
import sys
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .errors import ToolError
from .fleet import MODES, critical_matches, format_targets, is_command_text, run_log_entry, run_tags, stamp, who
from .fsguard import new_owner_only_dir, read_private_text, write_private_file
from .paths import Paths
from .store import Firewall
from .validate import is_guid

GRACE_MIN = 15  # later start = missed: a 02:00 reboot must never run at 08:00 because the computer was off
KEEP_DAYS = 30
STATES = ("Pending", "Running", "Done", "Missed", "Cancelled", "Error", "Interrupted")
FIELDS = ("Id", "Status", "AtUtc", "Mode", "Command", "AnswerYes", "Critical", "FirewallIds", "TargetNames",
          "Created", "CreatedBy", "Result", "Updated", "TaskGone")
_ISO_RX = re.compile(
    r"(?P<base>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(?P<frac>\d{1,9}))?(?P<tz>Z|[+-]\d\d:\d\d)?", re.ASCII
)
_TIME_RX = re.compile(r"(today|tomorrow)\s+([01]?\d|2[0-3]):([0-5]\d)", re.IGNORECASE | re.ASCII)

Job = dict[str, Any]


def format_job_time(at: datetime) -> str:
    return at.strftime("%a %Y-%m-%d %H:%M")


def _clock_change(at: datetime) -> bool:
    """Wall time skipped (spring forward) or repeated (fall back) on this computer's clock: both readings of the
    ambiguous fold differ only then (PEP 495)."""
    return at.replace(fold=0).timestamp() != at.replace(fold=1).timestamp()


def convert_schedule_time(text: str, now: datetime) -> tuple[datetime | None, str | None]:
    """Only "today HH:mm" / "tomorrow HH:mm" on this computer's clock. Returns (at, None) or (None, error)."""
    m = _TIME_RX.fullmatch(text)
    if not m:
        return None, 'Use "today HH:mm" or "tomorrow HH:mm" (24-hour clock), e.g. today 19:30 or tomorrow 02:00.'
    day = now.replace(hour=0, minute=0, second=0, microsecond=0)
    if m.group(1).lower() == "tomorrow":
        day += timedelta(days=1)
    at = day.replace(hour=int(m.group(2)), minute=int(m.group(3)))
    if _clock_change(at):
        return None, f"{format_job_time(at)} falls into a daylight saving clock change. Pick another time."
    if at < now + timedelta(minutes=2):
        later = ", or tomorrow" if day.date() == now.date() else ""
        return None, f"{format_job_time(at)} is less than 2 minutes from now. Pick a later time{later}."
    return at, None


def job_dir(paths: Paths) -> Path:
    return paths.root / "jobs"


def job_path(paths: Paths, job_id: str) -> Path:
    return job_dir(paths) / f"{job_id}.json"


def parse_utc(text: str) -> datetime:
    """ISO 8601 as .NET writes it ("o": 7 fraction digits, "Z"). Parsed by hand: datetime.fromisoformat accepts
    only 3 or 6 fraction digits before Python 3.11."""
    m = _ISO_RX.fullmatch(text)
    if not m:
        raise ValueError(f"not an ISO 8601 time: {text!r}")
    at = datetime.strptime(m.group("base"), "%Y-%m-%dT%H:%M:%S")
    if m.group("frac"):
        at = at.replace(microsecond=int(m.group("frac")[:6].ljust(6, "0")))
    tz = m.group("tz")
    if tz and tz != "Z":
        sign = -1 if tz[0] == "-" else 1
        offset = timedelta(hours=int(tz[1:3]), minutes=int(tz[4:6]))
        return (at - sign * offset).replace(tzinfo=timezone.utc)
    return at.replace(tzinfo=timezone.utc)


def job_utc(job: Job) -> datetime:
    return parse_utc(str(job["AtUtc"]))


def job_local_time(job: Job) -> str:
    return format_job_time(job_utc(job).astimezone().replace(tzinfo=None))


def save_job(paths: Paths, job: Job) -> None:
    # Owner-only, like the data folder: only this user can plant or edit a job.
    new_owner_only_dir(job_dir(paths))
    write_private_file(job_path(paths, job["Id"]), json.dumps(job, indent=2) + "\n")


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def read_job(paths: Paths, job_id: str) -> Job | None:
    """Re-validated like typed input: the file is executed later without anyone watching."""
    try:
        text = read_private_text(job_path(paths, job_id))
        job = json.loads(text) if text else None
    except (OSError, ValueError, ToolError):
        return None
    if not isinstance(job, dict) or any(f not in job for f in FIELDS):
        return None
    ids = job["FirewallIds"]
    ok = (
        job["Id"] == job_id and job["Mode"] in MODES and isinstance(job["Command"], str)
        and is_command_text(job["Command"]) and isinstance(ids, list) and ids
        and all(isinstance(i, str) and is_guid(i) for i in ids) and job["Status"] in STATES
        # Exact types: bool("false") is True, so a string here would turn auto-yes on.
        and isinstance(job["AnswerYes"], bool) and isinstance(job["TaskGone"], bool)
        and _is_str_list(job["Critical"]) and _is_str_list(job["TargetNames"])
        and all(isinstance(job[f], str) for f in ("Result", "Created", "CreatedBy", "Updated"))
    )
    if not ok:
        return None
    try:
        job_utc(job)
    except (TypeError, ValueError):
        return None
    return job


def set_job_state(paths: Paths, job: Job, status: str, result: str) -> None:
    job["Status"], job["Result"], job["Updated"] = status, result, stamp()
    save_job(paths, job)


class JobScheduler:
    """What a platform must offer (jobsched_darwin / jobsched_linux)."""

    name = ""

    def problem(self) -> str | None:
        """Why scheduling cannot work here, or None."""
        raise NotImplementedError

    def keep_on_hint(self) -> str:
        """What must stay true until the job runs, shown before RUN."""
        raise NotImplementedError

    def register(self, job_id: str, at: datetime, argv: list[str], err_log: Path) -> None:
        """err_log: where the OS writes what the run prints to stderr (e.g. if it cannot start at all)."""
        raise NotImplementedError

    def finished(self, job_id: str) -> None:
        """Called by the run itself at its end: must not end the calling process."""
        raise NotImplementedError

    def remove(self, job_id: str) -> None:
        raise NotImplementedError

    def is_running(self, job_id: str) -> bool:
        raise NotImplementedError


def job_list(paths: Paths, sched: JobScheduler, now: datetime | None = None) -> list[Job]:
    """Marks overdue jobs, removes their leftover OS entries, drops finished jobs older than KEEP_DAYS."""
    d = job_dir(paths)
    if not d.is_dir():
        return []
    now_utc = (now or datetime.now()).astimezone(timezone.utc)
    jobs = []
    for f in sorted(d.glob("*.json")):
        if not is_guid(f.stem):
            continue
        job = read_job(paths, f.stem)
        if job is None:
            continue
        at = job_utc(job)
        over = now_utc > at + timedelta(minutes=GRACE_MIN)
        if over and job["Status"] == "Pending":
            set_job_state(paths, job, "Missed",
                          "Not started in time (computer off, asleep or user logged off). Nothing sent.")
        elif over and job["Status"] == "Running" and not sched.is_running(job["Id"]):
            set_job_state(paths, job, "Interrupted",
                          "Stopped before the end (shut down, user logged off or killed). Check the logs.")
        if job["Status"] not in ("Pending", "Running"):
            if not job["TaskGone"]:
                sched.remove(job["Id"])
                job["TaskGone"] = True
                save_job(paths, job)
            if (now_utc - at).days > KEEP_DAYS:
                f.unlink(missing_ok=True)
                continue
        jobs.append(job)
    return jobs


def new_fleet_job(paths: Paths, sched: JobScheduler, targets: list[Firewall], mode: str, command: str,
                  answer_yes: bool, critical: list[str], at: datetime, argv: Callable[[str], list[str]],
                  run_log: Path, problem: str | None) -> Job:
    """Saves the job file, then registers it with the OS. argv(job_id) is the command line of the run."""
    if at < datetime.now() + timedelta(minutes=1):
        raise ToolError(
            f"{format_job_time(at)} is now less than a minute away. Nothing scheduled - enter a later time."
        )
    if problem:
        raise ToolError(problem)
    job: Job = {
        "Id": str(uuid.uuid4()), "Status": "Pending",
        "AtUtc": at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.0000000Z"),
        "Mode": mode, "Command": command, "AnswerYes": answer_yes, "Critical": list(critical),
        "FirewallIds": [fw.id for fw in targets], "TargetNames": [fw.name for fw in targets],
        "Created": stamp(), "CreatedBy": who(),
        "Result": "", "Updated": "", "TaskGone": False,
    }
    save_job(paths, job)
    try:
        sched.register(job["Id"], at, argv(job["Id"]), run_log.parent / "scheduled-runs.err")
    except (ToolError, OSError) as e:
        job_path(paths, job["Id"]).unlink(missing_ok=True)
        raise ToolError(f"{sched.name} refused the job: {e} Nothing scheduled.") from None
    run_log_entry(run_log, [f"{MODES[mode]} > {command}", f"{len(targets)} firewall(s)",
                            f"SCHEDULED job {job['Id'][:8]} for {format_job_time(at)}",
                            *run_tags(answer_yes, critical)],
                  ["nothing sent yet"], [f"     targets: {format_targets(targets)}"])
    return job


def cancel_job(paths: Paths, sched: JobScheduler, job: Job, run_log: Path) -> str:
    """Returns what happened, for the screen."""
    if datetime.now(timezone.utc) > job_utc(job) - timedelta(minutes=1) or sched.is_running(job["Id"]):
        return "Starting or running now - cannot be cancelled. Check the job list and the logs when it ends."
    sched.remove(job["Id"])
    # Even if the OS entry survived, a run only starts from a Pending job file.
    fresh = read_job(paths, job["Id"])
    if fresh is None or fresh["Status"] != "Pending":
        return f"Not cancelled: the job is {fresh['Status'] if fresh else 'gone'} now."
    fresh["TaskGone"] = True
    set_job_state(paths, fresh, "Cancelled", f"Cancelled {datetime.now():%Y-%m-%d %H:%M} by {who()}. Nothing sent.")
    run_log_entry(run_log, [f"{MODES[fresh['Mode']]} > {fresh['Command']}",
                            f"CANCELLED scheduled job {fresh['Id'][:8]} for {job_local_time(fresh)}"], ["nothing sent"])
    return "Cancelled. Nothing will be sent."


def skip_reason(job: Job, now_utc: datetime) -> str | None:
    """Why an unattended start must not run the job. Status first: Cancelled or already run. Too early = started
    by hand: keep it for its real time."""
    late = (now_utc - job_utc(job)).total_seconds() / 60
    if job["Status"] != "Pending":
        return f"job is {job['Status']}"
    if late < -2:
        return f"started {int(-late)} min early (by hand?), job stays Pending"
    if late > GRACE_MIN:
        return f"MISSED: started {int(late)} min late (computer off, asleep or user logged off)"
    return None


def unconfirmed_critical(job: Job) -> list[str]:
    """The rules may have changed since scheduling: a new match was never confirmed."""
    return [c for c in critical_matches(job["Mode"], job["Command"]) if c not in job["Critical"]]


def for_platform(platform: str | None = None) -> JobScheduler:
    if (platform or sys.platform) == "darwin":
        from .jobsched_darwin import LaunchdScheduler

        return LaunchdScheduler()
    from .jobsched_linux import SystemdScheduler

    return SystemdScheduler()
