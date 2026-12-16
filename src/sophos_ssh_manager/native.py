"""Run system tools by absolute path. Port of Start-NativeProcess / Invoke-Native."""

from __future__ import annotations

import os
import signal
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .errors import ToolError


@dataclass(frozen=True)
class NativeResult:
    exit: int
    out: str
    err: str


def child_env(extra: Mapping[str, str | None] | None = None) -> dict[str, str]:
    """Environment for a child process. A None value removes the variable."""
    env = dict(os.environ)
    # No agent socket: only the tool's own key may ever be offered to a firewall.
    env.pop("SSH_AUTH_SOCK", None)
    for key, value in (extra or {}).items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    return env


def spawn(exe: str, args: Sequence[str], env: Mapping[str, str | None] | None = None,
          **popen: Any) -> subprocess.Popen[bytes]:
    """Every child process starts here: absolute path, argument list, no shell, cleaned environment.

    Own session: no controlling terminal for the child, and a kill reaches the whole process group
    (ssh may start helpers such as askpass, scp starts ssh)."""
    if not os.path.isabs(exe):
        raise ValueError(f"not an absolute path: {exe}")
    return subprocess.Popen(  # noqa: S603 - fixed absolute exe, argument list, no shell
        [exe, *args], env=child_env(env), start_new_session=True, **popen
    )


def run_native(
    exe: str,
    args: Sequence[str],
    env: Mapping[str, str | None] | None = None,
    timeout: float = 30.0,
    stdin_text: str | None = None,
) -> NativeResult:
    """Run exe with stdin closed, so nothing can ever prompt on the terminal.

    stdin_text: fed to stdin instead, for secrets that must not appear on a command line.
    """
    stdin = subprocess.DEVNULL if stdin_text is None else subprocess.PIPE
    proc = spawn(exe, args, env, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        out, err = proc.communicate(None if stdin_text is None else stdin_text.encode("utf-8"), timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_group(proc)
        proc.communicate()
        raise ToolError(f"{os.path.basename(exe)} did not answer within {int(timeout)}s.") from None
    return NativeResult(proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"))


def kill_group(proc: subprocess.Popen[bytes]) -> None:
    """Kills the child's whole process group. Only while the child is not reaped yet: after that its pid (= the
    group id) may belong to another process."""
    if proc.returncode is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def last_line(text: str) -> str:
    """Last non-blank line, trimmed. Port of Get-LastLine."""
    lines = [line for line in text.splitlines() if line.strip()]
    return lines[-1].strip() if lines else ""
