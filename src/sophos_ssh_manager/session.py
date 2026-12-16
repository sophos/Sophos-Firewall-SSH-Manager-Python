"""Session start shared by the dashboard, the fleet command and scheduled runs. Port of Initialize-Session
(prerequisites, script write risk, data folder, algorithms). Single-instance lock: lock; stray ssh cleanup: own
process group in engine and native.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from . import acl, fsguard
from .errors import ToolError
from .native import run_native
from .paths import Paths
from .sshargs import MIN_SSH_VERSION, SSH, SSH_KEYGEN, parse_ssh_version, query_algorithms


@dataclass
class Session:
    paths: Paths
    ssh_version: tuple[int, int]
    algos: dict[str, str]
    notices: list[str] = field(default_factory=list)


def check_prerequisites(notices: list[str]) -> tuple[int, int]:
    for exe in (SSH, SSH_KEYGEN):
        if not os.path.isfile(exe):
            raise ToolError(f"Missing {exe}. Install the OpenSSH client (Linux: package openssh-client).")
    r = run_native(SSH, ["-V"])
    version = parse_ssh_version(r.err + r.out)
    if version is None:
        raise ToolError(f"Cannot read the OpenSSH version: {r.err.strip()}")
    if version < MIN_SSH_VERSION:
        need = ".".join(map(str, MIN_SSH_VERSION))
        raise ToolError(f"OpenSSH {version[0]}.{version[1]} is too old; {need} or newer is needed.")
    if os.geteuid() == 0:
        notices.append("Tip: no need to run as root. A normal (ideally dedicated) user is enough.")
    return version


def initialize_session(paths: Paths) -> Session:
    notices: list[str] = []
    version = check_prerequisites(notices)
    try:
        risk = fsguard.tool_write_risk()
    except OSError:
        risk = None  # e.g. a network share that refuses stat: no warning rather than no tool
    if risk:
        notices.append(risk)
    fixed = fsguard.initialize_owner_only_dir(paths.root)
    if fixed:
        notices.append(
            f"Repaired too-open permissions on {fixed} item(s) in the data folder; other accounts had access. "
            f'Check who changed it: {acl.inspect_command()} "{paths.root}"'
        )
    fsguard.new_owner_only_dir(paths.key_dir)
    if not paths.known_hosts.exists():
        fsguard.write_private_file(paths.known_hosts, "")
    return Session(paths=paths, ssh_version=version, algos=query_algorithms(), notices=notices)
