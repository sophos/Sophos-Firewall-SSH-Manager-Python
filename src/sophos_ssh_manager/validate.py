"""Input validation shared by every screen. Port of Test-UserInput, Test-HostInput, Split-HostPort."""

from __future__ import annotations

import ipaddress
import re

# re.ASCII: without it \d and \w also match non-ASCII digits and letters.
_USER_RX = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,31}", re.ASCII)
_IPV4_RX = re.compile(r"[0-9]{1,3}(\.[0-9]{1,3}){3}", re.ASCII)
_IPV4_LEADING_ZERO_RX = re.compile(r"(^|\.)0[0-9]", re.ASCII)
_IPV6_CHARS_RX = re.compile(r"[0-9a-fA-F:.]+", re.ASCII)
_DIGITS_DOTS_RX = re.compile(r"[0-9.]+", re.ASCII)
_LABEL = r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DNS_RX = re.compile(rf"(?=.{{1,253}}\Z){_LABEL}(\.{_LABEL})*\.?", re.ASCII)
_BRACKET_RX = re.compile(r"\[([0-9a-fA-F:.]+)\](?::([0-9]{1,5}))?", re.ASCII)
_HOST_PORT_RX = re.compile(r"([^:]+):([0-9]{1,5})", re.ASCII)
_GUID_RX = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", re.ASCII)
_NAME_UNSAFE_RX = re.compile(r"[^A-Za-z0-9_ .\-()]", re.ASCII)

DEFAULT_PORT = 22
NAME_HINT = "Invalid name. Allowed: letters, digits, space . - _ ( ), max 40 characters."


def is_valid_user(user: str) -> bool:
    return _USER_RX.fullmatch(user) is not None


def is_guid(text: str) -> bool:
    return _GUID_RX.fullmatch(text) is not None


def safe_name(text: object) -> str:
    """Only the characters a display name may hold."""
    return _NAME_UNSAFE_RX.sub("", str(text))


def is_valid_name(name: str) -> bool:
    return 0 < len(name) <= 40 and not _NAME_UNSAFE_RX.search(name)


def default_name(host: str) -> str:
    # Default only: IPv6 colons are dropped here, typed names are never altered silently.
    return safe_name(host).strip()[:40]


def is_valid_host(host: str) -> bool:
    """Strict allow-list: IPv4, IPv6 (no scope id) or DNS name. Blocks ssh option injection."""
    if not host or not host.strip() or host.startswith("-"):
        return False
    # fullmatch, never search with $: $ also matches before a trailing newline.
    if _IPV4_RX.fullmatch(host):
        # Leading zeros refused: some resolvers read "010.0.0.1" as octal, i.e. 8.0.0.1.
        if _IPV4_LEADING_ZERO_RX.search(host):
            return False
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            return False
        return True
    if ":" in host:
        if not _IPV6_CHARS_RX.fullmatch(host):
            return False
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return False
        return True
    if _DIGITS_DOTS_RX.fullmatch(host):
        return False  # "10.1" style shorthand
    return _DNS_RX.fullmatch(host) is not None


def canonical_host(host: str) -> str:
    """One spelling per address: IPv6 compressed ("2001:0DB8:0::1" -> "2001:db8::1"), names in lower case without
    trailing dot. Duplicate checks compare this, so one firewall cannot be added twice under two spellings."""
    h = host.strip().lower().rstrip(".")
    if ":" in h and _IPV6_CHARS_RX.fullmatch(h):
        try:
            return str(ipaddress.IPv6Address(h))
        except ValueError:
            pass
    return h


def split_host_port(text: str) -> tuple[str, int]:
    """Return (canonical host, port): see canonical_host. Does not validate."""
    t = text.strip()
    m = _BRACKET_RX.fullmatch(t) or _HOST_PORT_RX.fullmatch(t)
    if m:
        host, port = m.group(1), int(m.group(2)) if m.group(2) else DEFAULT_PORT
    else:
        host, port = t, DEFAULT_PORT
    return canonical_host(host), port


def same_target(host_a: str, port_a: int, host_b: str, port_b: int) -> bool:
    return port_a == port_b and canonical_host(host_a) == canonical_host(host_b)


# Every label hex ("0x7f") or decimal: the resolver reads such a "name" as an IPv4 address (inet_aton forms like
# 0x7f000001 = 127.0.0.1), which bypasses the IPv4 rules above.
_NUMERIC_LABEL_RX = re.compile(r"(0[xX][0-9a-fA-F]*|[0-9]+)", re.ASCII)


def target_host_problem(host: str) -> str | None:
    """Why a valid host is still no firewall address to add, or None. Only for new entries: is_valid_host alone
    guards files on load, so an existing entry never stops loading."""
    try:
        addr: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(host)
    except ValueError:
        labels = host.rstrip(".").split(".")
        if all(_NUMERIC_LABEL_RX.fullmatch(label) for label in labels):
            return "a numeric name the resolver would read as an IPv4 address; enter the address itself"
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_unspecified:
        return "0.0.0.0 / :: means this computer, not a firewall"
    if addr.is_multicast:
        return "a multicast address, not one device"
    if isinstance(addr, ipaddress.IPv4Address) and addr == ipaddress.IPv4Address("255.255.255.255"):
        return "the broadcast address, not one device"
    return None


def is_valid_port(port: int) -> bool:
    return 1 <= port <= 65535
