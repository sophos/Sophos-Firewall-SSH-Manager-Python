"""Host key scan and pinning. Never automatic: every pin follows an admin decision in the UI.

Port of Get-HostKeys, Test-FingerprintOutOfBand (check part) and the pinning steps of
Add-FirewallInteractive, Approve-HostKeyInteractive and Remove-FirewallInteractive.
The prompts themselves live in screens.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from .fsguard import read_private_text, write_private_file
from .keys import HostKey, parse_scanned_host_keys
from .native import last_line, run_native
from .paths import Paths
from .sshargs import SSH, scan_ssh_args
from .store import (
    Firewall,
    add_known_hosts,
    is_ha_pair,
    load_firewalls,
    new_pinned_key_records,
    remove_known_hosts,
    save_firewall,
    save_firewalls,
)

_FINGERPRINT_RX = re.compile(r"SHA256:[A-Za-z0-9+/]{43}", re.ASCII)
_PREFIX_RX = re.compile(r"\Asha256:", re.ASCII | re.IGNORECASE)


@dataclass(frozen=True)
class ScanResult:
    keys: list[HostKey]
    error: str


def get_host_keys(fw: Firewall, paths: Paths, timeout: int, algos: Mapping[str, str]) -> ScanResult:
    """The host keys the firewall presents now, for pinning after admin confirmation.

    ssh with every auth method off (no credential is offered) writes the key into a scratch
    known_hosts, which is parsed and deleted. Uses the same client and algorithms as the checks.
    """
    scan = paths.known_hosts_scan
    write_private_file(scan, "")
    try:
        r = run_native(SSH, scan_ssh_args(fw, scan, timeout, algos), timeout=timeout + 10)
        return ScanResult(parse_scanned_host_keys(read_private_text(scan) or ""), last_line(r.err))
    finally:
        scan.unlink(missing_ok=True)


def normalize_fingerprint(text: str) -> str | None:
    """'SHA256:...' as ssh-keygen prints it, from what an admin pasted; None if it is not one."""
    fp = "SHA256:" + _PREFIX_RX.sub("", text.strip(), count=1).rstrip("=")
    return fp if _FINGERPRINT_RX.fullmatch(fp) else None


def fingerprint_matches(keys: Iterable[HostKey], fingerprint: str) -> bool:
    """Out-of-band check: case-sensitive, base64 is."""
    return any(k.fingerprint == fingerprint for k in keys)


def pinned_fingerprints(fw: Firewall) -> set[str]:
    return {str(k.get("Fingerprint")) for k in fw.host_keys}


def unpinned_keys(fw: Firewall, presented: Sequence[HostKey]) -> list[HostKey]:
    pinned = pinned_fingerprints(fw)
    return [k for k in presented if k.fingerprint not in pinned]


def firewalls_sharing_keys(firewalls: Iterable[Firewall], keys: Sequence[HostKey]) -> list[Firewall]:
    """Already trusted firewalls with one of these keys: same device, different address."""
    fps = {k.fingerprint for k in keys}
    return [fw for fw in firewalls if pinned_fingerprints(fw) & fps]


def add_firewall_pinned(paths: Paths, fw: Firewall, keys: Sequence[HostKey]) -> None:
    """New firewall with its first host key(s), after the admin accepted them."""
    fw.host_keys = new_pinned_key_records(keys, "initial")
    remove_known_hosts(paths, fw)
    add_known_hosts(paths, fw, keys)
    save_firewalls(paths, [*load_firewalls(paths), fw])


def pin_additional(paths: Paths, fw: Firewall, new: Sequence[HostKey]) -> None:
    """[1] in the review: keep the old keys, add these (HA pair: both nodes trusted)."""
    add_known_hosts(paths, fw, new)
    fw.host_keys = fw.host_keys + new_pinned_key_records(new, "HA node" if is_ha_pair(fw) else "admin approved")
    save_firewall(paths, fw)


def pin_replace(paths: Paths, fw: Firewall, presented: Sequence[HostKey]) -> None:
    """[2] in the review: device replaced or reset, trust only what it presents now."""
    remove_known_hosts(paths, fw)
    add_known_hosts(paths, fw, presented)
    fw.host_keys = new_pinned_key_records(presented, "replaced")
    save_firewall(paths, fw)


def remove_firewall(paths: Paths, fw: Firewall) -> None:
    save_firewalls(paths, [f for f in load_firewalls(paths) if f.id != fw.id])
    remove_known_hosts(paths, fw)
