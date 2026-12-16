"""Commands without the dashboard: add a firewall with host key pinning, and run one full check of every
firewall (e.g. from a script). The add steps are shared with the [A] screen, so both follow the same rules: a host
key is pinned only after the admin confirms it, interactively or by giving the fingerprint read on the firewall.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from . import passstore
from .askpass import askpass_env
from .checks import CheckResult, record_full_result, run_check
from .engine import SshSession
from .errors import ToolError
from .hostkeys import (
    add_firewall_pinned,
    fingerprint_matches,
    firewalls_sharing_keys,
    get_host_keys,
    normalize_fingerprint,
)
from .keys import HostKey
from .paths import Paths
from .session import Session
from .sshargs import SSH, login_ssh_args
from .store import Firewall, format_host_port, load_firewalls
from .term import clean
from .validate import (
    NAME_HINT,
    default_name,
    is_valid_host,
    is_valid_name,
    is_valid_port,
    same_target,
    split_host_port,
    target_host_problem,
)

MAX_PARALLEL = 8
# say(color, *lines): one indented line each. The screens paint them; --add-firewall prints plain text.
Say = Callable[..., None]


def session_opener(session: Session, fw: Firewall, timeout: int) -> Callable[[], SshSession]:
    paths: Paths = session.paths
    env = askpass_env(paths, passstore.for_paths(paths))
    args = login_ssh_args(fw, paths, timeout, session.algos)
    return lambda: SshSession(SSH, args, env)


def full_check(session: Session, fw: Firewall, timeout: int) -> CheckResult:
    """Worker thread part: the check only. HA bookkeeping follows in the main thread (record_full_result)."""
    return run_check(fw.host, fw.port, "full", timeout, session_opener(session, fw, timeout))


def _print_result(fw: Firewall, r: CheckResult) -> None:
    # clean(): names come from firewalls.json (hand-edited or imported), texts from the firewall and ssh.
    state = r.ha_state if r.ha_state and r.ha_state != "Active" else fw.ha_role or "-"
    ha = clean((f"{fw.ha_node} " if fw.ha_node else "") + state)
    print(f"  {r.status:<5} {clean(fw.name)[:20]:<20} {format_host_port(fw)[:24]:<24} {r.ssh:<9} HA: {ha:<18} "
          f"{clean(r.uptime)}")
    if r.reason:
        print(f"        {clean(r.reason)}")
    if r.firmware:
        print(f"        {clean(r.firmware)}{', ' + clean(r.model) if r.model else ''}")


def check_all(session: Session, timeout: int) -> int:
    firewalls = load_firewalls(session.paths)
    if not firewalls:
        print("  No firewalls yet. Add one with: ./sophos-ssh-manager --add-firewall HOST[:PORT]")
        return 0
    print(f"  Checking {len(firewalls)} firewall(s) ...")
    with ThreadPoolExecutor(MAX_PARALLEL) as pool:
        checked = list(pool.map(lambda fw: full_check(session, fw, timeout), firewalls))
    results = [(r, record_full_result(session.paths, fw, r)) for fw, r in zip(firewalls, checked, strict=True)]
    order = {"FAIL": 0, "WARN": 1, "OK": 2}  # problems first, like the dashboard
    for fw, (r, event) in sorted(zip(firewalls, results, strict=True), key=lambda x: order.get(x[1][0].status, 0)):
        _print_result(fw, r)
        if event:
            print(f"        ! {clean(event)}")
    return 0 if all(r.status == "OK" for r, _ in results) else 1


def _say(_color: str, *lines: str) -> None:
    for line in lines:
        print(f"  {line}")


def _confirm(question: str) -> bool:
    if not sys.stdin.isatty():
        return False
    answer = input(f"  {question} [y/N] ").strip().lower()
    return answer in ("y", "yes", "j", "ja")


# --- add a firewall: steps shared with the [A] screen ---

def find_duplicate(firewalls: list[Firewall], host: str, port: int) -> Firewall | None:
    return next((f for f in firewalls if same_target(f.host, f.port, host, port)), None)


def scan_new_firewall(session: Session, fw: Firewall, firewalls: list[Firewall], timeout: int, say: Say,
                      acl_hint: str) -> list[HostKey] | None:
    """Probe, read the host keys the firewall presents and show them for the admin's decision. None (the reason
    is shown) when it cannot be pinned now."""
    say("DarkGray", "", "Checking connection ...")
    probe = run_check(fw.host, fw.port, "probe", timeout)
    if probe.status != "UP":
        say("Red", f"Not reachable: {clean(probe.reason)}")
        # DNS and routing failures are not an ACL problem: no ACL hint there.
        if re.match(r"(No answer|TCP/\d+ refused|Private address)", probe.reason):
            say("Yellow", "The firewall must answer on SSH before its host key can be pinned. Check Device access /",
                f"Local service ACL exception{acl_hint}, then add it again.")
        return None
    say("Green", f"TCP/{fw.port} reachable ({probe.latency_ms} ms).")
    scan = get_host_keys(fw, session.paths, timeout, session.algos)
    if not scan.keys:
        say("Red", "Port is open, but no SSH host key could be read - not an SSH server, or the firewall closed the "
            "connection before SSH started (check the Local service ACL exception rule).")
        if scan.error:
            say("DarkGray", f"ssh: {clean(scan.error)}")
        return None
    say("Yellow", "", "HOST KEY NOT YET TRUSTED (expected on first contact)",
        "This is the SSH equivalent of the expected certificate warning: there is nothing",
        "to compare against yet. The firewall presented these host keys:", "")
    say("White", *[f"  {k.type:<22} {k.fingerprint}" for k in scan.keys], "")
    same = firewalls_sharing_keys(firewalls, scan.keys)
    if same:
        say("Green", f"Matches already trusted firewall '{clean(same[0].name)}' ({same[0].host}) - same device, "
            "different address.")
    say("DarkGray", "Only accept if you trust the network path, or verified the fingerprint another way.",
        "After pinning, any change of this key is reported as HOST KEY CHANGED and refused.", "")
    return scan.keys


def verify_fingerprint(keys: list[HostKey], fingerprint: str, say: Say) -> bool:
    """Out-of-band check against a fingerprint read on the device itself."""
    if fingerprint_matches(keys, fingerprint):
        say("Green", "Fingerprint matches.")
        return True
    say("Red", "Fingerprint does NOT match any presented key - possible man-in-the-middle. Not pinned.")
    return False


def pin_and_check(session: Session, fw: Firewall, keys: list[HostKey], timeout: int,
                  say: Say) -> tuple[CheckResult, str | None]:
    """Pins the accepted keys, then the first full check. Returns the result and an event line, if any."""
    add_firewall_pinned(session.paths, fw, keys)
    say("Green", "Added and host key pinned.")
    say("DarkGray", "Testing key login + Advanced Shell ...")
    r = full_check(session, fw, timeout)
    return r, record_full_result(session.paths, fw, r)


def add_firewall(session: Session, text: str, name: str | None, trust: str | None, timeout: int) -> int:
    host, port = split_host_port(text)
    if not is_valid_host(host) or not is_valid_port(port):
        raise ToolError("Invalid host or port. Allowed: IPv4, IPv6 ([addr]:port), DNS name.")
    problem = target_host_problem(host)
    if problem:
        raise ToolError(f"Not a firewall address: {problem}.")
    firewalls = load_firewalls(session.paths)
    dup = find_duplicate(firewalls, host, port)
    if dup:
        raise ToolError(f"This firewall is already in the list as '{clean(dup.name)}'.")
    name = name if name is not None else default_name(host)
    if not is_valid_name(name):
        raise ToolError(NAME_HINT)
    fw = Firewall.new(name, host, port)
    keys = scan_new_firewall(session, fw, firewalls, timeout, _say, " for this computer")
    if keys is None:
        return 1
    if trust is not None:
        fp = normalize_fingerprint(trust)
        if fp is None:
            raise ToolError("--trust: not a SHA256 fingerprint (43 base64 characters after SHA256:).")
        if not verify_fingerprint(keys, fp, _say):
            return 1
    elif not _confirm(f"Trust and pin this host key for {host}?"):
        print("  Not added. To pin without a prompt, pass the fingerprint you verified: --trust SHA256:...")
        return 1
    r, event = pin_and_check(session, fw, keys, timeout, _say)
    _print_result(fw, r)
    if r.ssh == "Denied":
        print("  -> Add the public key on the firewall. It will turn green once it works.")
    if r.ha_role or r.ha_node:
        print("  HA cluster detected. After a failover the other node presents its own host key: review it then.")
    if event:
        print(f"  ! {clean(event)}")
    return 0 if r.status == "OK" else 1
