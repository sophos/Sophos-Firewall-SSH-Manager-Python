"""Import of the firewall list and pinned host keys from the Windows edition (a copy of its data folder,
%LOCALAPPDATA%\\SophosSshManager). The key cannot move: its passphrase is sealed with Windows DPAPI, so this
edition uses its own key, which must be added to every imported firewall.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .errors import ToolError
from .fsguard import read_private_text
from .hostkeys import pinned_fingerprints
from .keys import HostKey, parse_scanned_host_keys
from .paths import Paths
from .store import Firewall, add_known_hosts, known_hosts_pattern, load_firewalls, save_firewalls
from .validate import same_target


@dataclass
class ImportReport:
    imported: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    unpinned: list[str] = field(default_factory=list)  # imported without a usable pinned key: review with [T]


def _keys_for(fw: Firewall, known_hosts: str) -> list[HostKey]:
    """Keys from the Windows known_hosts for this firewall, only those its HostKeys records also name: a line
    that does not match the record was not pinned through the tool."""
    pattern = known_hosts_pattern(fw)
    lines = [line for line in known_hosts.splitlines() if line.split(None, 1)[:1] == [pattern]]
    recorded = pinned_fingerprints(fw)
    return [k for k in parse_scanned_host_keys("\n".join(lines)) if k.fingerprint in recorded]


def import_windows(source: Path, paths: Paths) -> ImportReport:
    src = Paths.under(source)
    if not src.firewalls.is_file():
        raise ToolError(f"{src.firewalls} not found. Copy the Windows data folder (%LOCALAPPDATA%\\SophosSshManager) "
                        "here first, with firewalls.json and known_hosts.")
    # Same validation as the tool's own file: an invalid entry stops the import, nothing is written.
    incoming = load_firewalls(src)
    known_hosts = read_private_text(src.known_hosts) or ""
    existing = load_firewalls(paths)
    report = ImportReport()
    new: list[tuple[Firewall, list[HostKey]]] = []
    for fw in incoming:
        dup = next((f for f in existing + [n for n, _ in new]
                    if f.id == fw.id or same_target(f.host, f.port, fw.host, fw.port)), None)
        if dup:
            report.skipped.append(f"{fw.name} ({fw.host}): already in the list as '{dup.name}'")
            continue
        keys = _keys_for(fw, known_hosts)
        if not keys:
            fw.host_keys = []
            report.unpinned.append(fw.name)
        new.append((fw, keys))
        report.imported.append(fw.name)
    if new:
        for fw, keys in new:
            if keys:
                add_known_hosts(paths, fw, keys)
        save_firewalls(paths, existing + [fw for fw, _ in new])
    return report
