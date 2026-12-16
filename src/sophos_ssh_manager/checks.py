"""One check of one firewall: DNS, TCP, then key login, console menu, Advanced Shell and `uptime`.

Port of the check worker ($Script:CheckScript with Get-HaRole, Get-SshFailure, Test-InternalIp),
Resolve-CheckResult and Update-HaInfo. Same status codes and reasons as the Windows edition; only
Windows wording ("this PC", "Windows user") is neutral here. Monitor-only: the session sends menu
numbers, "uptime", "exit" and "0", nothing else.
"""

from __future__ import annotations

import errno
import ipaddress
import re
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from .engine import (
    NO_MENU,
    NO_SHELL,
    SshSession,
    enter_advanced_shell,
    enter_menu,
    exit_menus,
    read_menu_header,
    to_title,
)
from .errors import ToolError
from .native import last_line
from .paths import Paths
from .store import Firewall, is_ha_pair, now_local, save_firewall

_ROLE = r"(Primary|Auxiliary|Standalone|Fault\w*)\b"
_INTERNAL_SUFFIX_RX = re.compile(
    r".*\.(local|lan|intern|internal|corp|home\.arpa|localdomain)", re.IGNORECASE | re.ASCII
)
_UPTIME_RX = r"(?m)^[^\n]*\bup\b[^\n]*load averages?:\s*[\d.]+,?\s*[\d.]+,?\s*[\d.]+"
_UPTIME_PARTS_RX = re.compile(r"\bup\s+(.+?),\s*(?:\d+\s+users?,\s*)?load averages?:\s*(.+)$")

KEY_CHANGED = (
    "HOST KEY CHANGED - possible man-in-the-middle, or firewall replaced/reset. Press [T] to review; "
    "do not accept without checking."
)


@dataclass
class CheckResult:
    status: str = "FAIL"  # OK / WARN / FAIL; UP after a successful probe
    ssh: str = "-"
    reason: str = ""
    uptime: str = ""
    latency_ms: int | None = None
    ha_role: str | None = None
    ha_node: str | None = None
    ha_state: str | None = None
    firmware: str | None = None
    model: str | None = None
    header: dict[str, str] = field(default_factory=dict)


def get_ha_role(text: str) -> str | None:
    """HA role from the menu header ("Current status: Primary (Active)") or the shell prompt ("... HA-Primary#")."""
    m = (
        re.search(rf"^\s*Current status:\s*{_ROLE}", text, re.IGNORECASE | re.MULTILINE)
        or re.search(rf"\b{_ROLE}\s*[#$>]?\s*$", last_line(text), re.IGNORECASE)
        or re.search(rf"\bHA[\s_-]*(?:Mode|Status|Role)?[\s:_-]*{_ROLE}", text, re.IGNORECASE)
    )
    return to_title(m.group(1)) if m else None


_FAILURES: list[tuple[str, str, str]] = [
    (r"REMOTE HOST IDENTIFICATION HAS CHANGED|host key for .* has changed", "KEY-CHG!", KEY_CHANGED),
    (r"No \S+ host key is known|host key is not known", "Unpinned",
     "Host key not pinned yet. Press [T] to review and pin it."),
    (r"Host key verification failed", "KEY-CHG!", KEY_CHANGED),
    (r"Permission denied \(publickey", "Denied",
     "Key login denied - public key missing under 'Public key authentication for admin', auth not enabled, "
     "or wrong user."),
    (r"Too many authentication failures", "Denied",
     "Too many authentication failures - the firewall may block this IP for a while "
     "(Administration > Admin and user settings > Login security)."),
    (r"incorrect passphrase|invalid format|Load key .*: ", "LocalKey",
     "Local private key could not be unlocked - run as the user that created it."),
    (r"UNPROTECTED PRIVATE KEY FILE|bad permissions", "LocalKey",
     "Local private key file permissions too open - restart the tool to repair them."),
    (r"no matching (key exchange|host key type|cipher|MAC)", "NoCipher",
     "No common SSH {0} - firewall firmware too old for modern SSH. Update the firmware."),
    (r"kex_exchange_identification|Connection closed by|Connection reset", "Closed",
     "SSH closed by firewall before login - IP blocked after failed logins (Login security), too many sessions, "
     "or source IP not allowed."),
    (r"Connection timed out|Operation timed out", "-",
     "SSH timed out on TCP/{port} although the port answered - firewall busy or SSH dropped on the way. "
     "Retry with [R]."),
    (r"Connection refused", "-",
     "TCP/{port} refused - SSH not enabled on this interface/zone (Device access), or wrong port."),
    (r"Could not resolve hostname", "-",
     "DNS lookup failed during SSH login (worked a moment before) - DNS server unstable? Retry with [R]."),
]


def ssh_failure(err: str, port: int) -> tuple[str, str]:
    """(ssh column, reason) for a session that ended before the main menu."""
    for pattern, code, reason in _FAILURES:
        m = re.search(pattern, err, re.IGNORECASE)
        if m:
            return code, reason.replace("{port}", str(port)).replace("{0}", m.group(1) if m.groups() else "")
    line = last_line(err)
    return "Error", line or "SSH session ended unexpectedly (no error text)."


def is_internal_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Internal (non-WAN) address? Then "unreachable" most often means the VPN is down."""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    nets = (
        ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16")
        if addr.version == 4 else ("fc00::/7", "fe80::/10")
    )
    return any(addr in ipaddress.ip_network(n) for n in nets)


def _resolve(host: str, timeout: float) -> list[str]:
    """Up to 2 addresses. getaddrinfo has no timeout of its own: run it in a thread."""
    out: list[str] = []

    def lookup() -> None:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError:
            return
        for info in infos:
            addr = str(info[4][0])
            if addr not in out:
                out.append(addr)

    t = threading.Thread(target=lookup, daemon=True)
    t.start()
    t.join(timeout)
    return out[:2] if not t.is_alive() else []


def _tcp(addrs: list[str], port: int, timeout: float, result: CheckResult) -> str | None:
    """None when connected (latency set), else the reason. No data is sent."""
    no_answer = (
        f"No answer on TCP/{port} - firewall offline, wrong IP/route, or SSH not allowed "
        "(Device access / Local service ACL exception)."
    )
    reason: str | None = None
    for addr in addrs:
        start = time.monotonic()
        try:
            with socket.create_connection((addr, port), timeout=timeout):
                result.latency_ms = int((time.monotonic() - start) * 1000)
                return None
        except ConnectionRefusedError:
            reason = f"TCP/{port} refused - SSH not enabled on this interface/zone (Device access), or wrong port."
        except TimeoutError:
            reason = no_answer
        except OSError as e:
            if e.errno == errno.EHOSTUNREACH:
                reason = "Host unreachable - routing, VPN or a firewall rule between this computer and the firewall."
            elif e.errno == errno.ENETUNREACH:
                reason = "Network unreachable - this computer has no route to it (VPN off?)."
            else:
                reason = f"TCP/{port} connect failed: {errno.errorcode.get(e.errno or 0, str(e))}"
    return reason


def run_check(
    host: str, port: int, mode: str, timeout: int, open_session: Callable[[], SshSession] | None = None
) -> CheckResult:
    """mode 'probe': DNS + TCP only (no login). 'full': plus key login, menu, Advanced Shell, uptime."""
    r = CheckResult()

    # 1. DNS
    try:
        addrs = [str(ipaddress.ip_address(host))]
    except ValueError:
        addrs = _resolve(host, timeout)
        if not addrs:
            internal = "." not in host or _INTERNAL_SUFFIX_RX.fullmatch(host)
            r.reason = (
                f"DNS lookup failed for internal name '{host}' - VPN disabled / internal DNS not reachable?"
                if internal else f"DNS lookup failed for '{host}' - check FQDN / DNS server."
            )
            return r

    # 2. TCP connect
    tcp_reason = _tcp(addrs, port, timeout, r)
    if tcp_reason:
        if "refused" not in tcp_reason and any(is_internal_ip(ipaddress.ip_address(a.split("%")[0])) for a in addrs):
            tcp_reason = "Private address not reachable (VPN/tunnel down?) - " + re.sub(r"^[^-]+-\s*", "", tcp_reason)
        r.reason = tcp_reason
        return r
    if mode == "probe":
        r.status = "UP"
        return r

    # 3. Key login, Sophos console menu, Advanced Shell, uptime
    if open_session is None:
        raise ValueError("a full check needs a session")
    with open_session() as s:
        main_text = enter_menu(s, timeout)
        if main_text is None:
            if s.exited(3.0) or s.eof:
                r.ssh, r.reason = ssh_failure(s.exit_error(), port)
                return r
            r.status, r.ssh, r.reason = "WARN", "Login OK", NO_MENU
            return r
        r.ssh = "Login OK"
        r.ha_role = get_ha_role(main_text)
        r.header = read_menu_header(main_text)
        r.ha_node, r.ha_state = r.header.get("ha_node"), r.header.get("ha_state")
        r.firmware, r.model = r.header.get("firmware"), r.header.get("model")
        if not enter_advanced_shell(s, main_text, timeout):
            r.status, r.reason = "WARN", NO_SHELL
            return r
        r.ssh = "Shell OK"
        if not r.ha_role:
            r.ha_role = get_ha_role(s.text[: s.pos])
        s.send_line("uptime")
        u = s.wait_for(_UPTIME_RX, timeout)
        if u:
            line = re.sub(r"\s+", " ", u.group(0).strip())
            um = _UPTIME_PARTS_RX.search(line)
            r.uptime = f"up {um.group(1)} | load {um.group(2).replace(',', '')}" if um else line
            r.status = "OK"
        else:
            r.status = "WARN"
            r.reason = "Advanced Shell OK, but 'uptime' output not recognized (tool issue, the firewall is fine)."
        exit_menus(s, 2)
        return r


def resolve_check_result(r: CheckResult, fw: Firewall) -> None:
    """A changed host key on a known HA pair can be a failover to the other node: WARN with guidance instead
    of a red alarm, but never call it safe and never auto-trust."""
    if r.ssh != "KEY-CHG!" or not is_ha_pair(fw):
        return
    r.status, r.ssh = "WARN", "HA-Key?"
    last = f"{fw.ha_node} / {fw.ha_role}" if fw.ha_node else fw.ha_role
    r.reason = (
        f"Host key differs - HA cluster (last seen {last}): failover to the other node, or a man-in-the-middle. "
        "Check, then press [T]."
    )


def update_ha_info(fw: Firewall, r: CheckResult) -> str | None:
    """Stores the HA role / node seen at login on fw (the caller saves it).

    Returns None when nothing changed, else the failover event text ("" if it was no failover).
    A different node name on the same address means an HA failover happened."""
    role, node = r.ha_role, r.ha_node
    if (fw.ha_role == role or not role) and (fw.ha_node == node or not node):
        return None
    event = ""
    if node and fw.ha_node and fw.ha_node != node:
        event = f"{fw.name}: HA failover - now answered by {node} (was {fw.ha_node})."
    if role:
        fw.ha_role = role
    if node:
        fw.ha_node = node
    fw.ha_seen = now_local()
    return event


def record_full_result(paths: Paths, fw: Firewall, r: CheckResult) -> str | None:
    """After a full check, in the main thread only (parallel checks must not race on firewalls.json):
    HA bookkeeping, then the HA-pair view of a changed host key. Returns an event line, if any."""
    event = update_ha_info(fw, r)
    if event is not None:
        # Runs inside the dashboard loop: a locked or hand-broken firewalls.json must not end monitoring.
        try:
            save_firewall(paths, fw)
        except (ToolError, OSError) as e:
            event = f"{fw.name}: HA info not saved - {e}"
    resolve_check_result(r, fw)
    return event or None
