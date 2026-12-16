"""firewalls.json and the pinned known_hosts file.

Port of Get-Firewalls, Save-Firewalls, Save-FirewallObject, Get-KnownHostsPattern, Add-KnownHosts,
Remove-KnownHosts, New-PinnedKeyRecords, Format-HostPort. Same JSON schema and field names as the
Windows edition, so its files import unchanged.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .errors import ToolError
from .fsguard import read_private_text, write_private_file
from .keys import HostKey
from .paths import Paths
from .validate import is_guid, is_valid_host, is_valid_port, is_valid_user, safe_name

_HA_NODE_RX = re.compile(r"[A-Za-z0-9_.-]{1,32}", re.ASCII)
_PORT_RX = re.compile(r"[0-9]{1,5}", re.ASCII)
_WHITESPACE_RX = re.compile(r"\s+", re.ASCII)

# Fixed: Sophos accepts "Public key authentication for admin" only for the default admin.
DEFAULT_USER = "admin"
_KNOWN_FIELDS = ("Id", "Name", "Host", "Port", "User", "Added", "HaRole", "HaNode", "HaSeen", "HostKeys")


def now_local() -> str:
    """Local time like PowerShell (Get-Date).ToString('s')."""
    return datetime.now().strftime("%Y-%m-%dT%H:%M:%S")


@dataclass
class Firewall:
    id: str
    name: str
    host: str
    port: int
    user: str = DEFAULT_USER
    added: str | None = None
    ha_role: str | None = None
    ha_node: str | None = None
    ha_seen: str | None = None
    host_keys: list[dict[str, Any]] = field(default_factory=list)
    # Fields this edition does not know, kept so a round trip never loses data.
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def new(cls, name: str, host: str, port: int) -> Firewall:
        return cls(id=str(uuid.uuid4()), name=name, host=host, port=port, added=now_local())

    def to_json(self) -> dict[str, Any]:
        return {
            "Id": self.id, "Name": self.name, "Host": self.host, "Port": self.port, "User": self.user,
            "Added": self.added, "HaRole": self.ha_role, "HaNode": self.ha_node, "HaSeen": self.ha_seen,
            "HostKeys": self.host_keys, **self.extra,
        }


def _parse_port(value: Any) -> int | None:
    # Windows writes a number; a hand-edited file may hold "22". bool is an int subclass in Python.
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and _PORT_RX.fullmatch(value.strip()):
        return int(value.strip())
    return None


def _opt_str(value: Any) -> str | None:
    return None if value is None or value == "" else str(value)


def _from_json(obj: Any, source: str) -> Firewall:
    if not isinstance(obj, dict):
        raise ToolError(f"{source}: every entry must be a JSON object. Fix or remove it in that file.")
    host, user = obj.get("Host"), obj.get("User")
    port = _parse_port(obj.get("Port"))
    fw_id = obj.get("Id")
    # Re-validate on load: a hand-edited host with a newline would write extra known_hosts lines.
    # Raise instead of skipping, because the next save would silently delete the entry.
    if (
        not isinstance(host, str) or not is_valid_host(host)
        or not isinstance(user, str) or not is_valid_user(user)
        or port is None or not is_valid_port(port)
        or not isinstance(fw_id, str) or not is_guid(fw_id)
    ):
        raise ToolError(f"{source}: entry '{safe_name(obj.get('Name', ''))}' has an invalid Host, User, Port or Id. "
                        "Fix or remove it in that file.")
    keys = obj.get("HostKeys")
    if isinstance(keys, dict):  # PowerShell may write a one-element array as a bare object
        keys = [keys]
    ha_node = _opt_str(obj.get("HaNode"))
    if ha_node is not None and not _HA_NODE_RX.fullmatch(ha_node):
        ha_node = None
    return Firewall(
        id=fw_id, name=str(obj.get("Name") or host), host=host, port=port, user=user,
        added=_opt_str(obj.get("Added")), ha_role=_opt_str(obj.get("HaRole")), ha_node=ha_node,
        ha_seen=_opt_str(obj.get("HaSeen")),
        host_keys=[k for k in keys if isinstance(k, dict)] if isinstance(keys, list) else [],
        extra={k: v for k, v in obj.items() if k not in _KNOWN_FIELDS},
    )


def load_firewalls(paths: Paths) -> list[Firewall]:
    raw = read_private_text(paths.firewalls)
    if raw is None or not raw.strip():
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ToolError(
            f"{paths.firewalls} is not valid JSON (line {e.lineno}). Fix it, or restore a backup."
        ) from None
    if isinstance(data, dict):  # PowerShell 5.1 may write a single entry without the array
        data = [data]
    if not isinstance(data, list):
        raise ToolError(f"{paths.firewalls} must hold a JSON array of firewalls.")
    return [_from_json(obj, str(paths.firewalls)) for obj in data]


def save_firewalls(paths: Paths, firewalls: Iterable[Firewall]) -> None:
    write_private_file(paths.firewalls, json.dumps([fw.to_json() for fw in firewalls], indent=2) + "\n")


def save_firewall(paths: Paths, fw: Firewall) -> None:
    """Replaces the entry with the same Id, re-reading the file so other changes on disk are kept."""
    save_firewalls(paths, [fw if f.id == fw.id else f for f in load_firewalls(paths)])


def is_ha_pair(fw: Firewall) -> bool:
    """HA cluster seen on this firewall. "Standalone" alone is no proof: a single box can report it too."""
    return bool(fw.ha_node or (fw.ha_role and fw.ha_role != "Standalone"))


def format_host_port(fw: Firewall) -> str:
    # IPv6 in brackets, same syntax split_host_port accepts: "fe80::1:2222" would be ambiguous.
    if fw.port == 22:
        return fw.host
    return f"[{fw.host}]:{fw.port}" if ":" in fw.host else f"{fw.host}:{fw.port}"


def known_hosts_pattern(fw: Firewall) -> str:
    return fw.host if fw.port == 22 else f"[{fw.host}]:{fw.port}"


def _read_known_hosts(paths: Paths) -> str:
    return read_private_text(paths.known_hosts) or ""


def add_known_hosts(paths: Paths, fw: Firewall, keys: Iterable[HostKey]) -> None:
    pattern = known_hosts_pattern(fw)
    current = _read_known_hosts(paths)
    if current and not current.endswith("\n"):
        current += "\n"
    write_private_file(paths.known_hosts, current + "".join(f"{pattern} {k.type} {k.blob}\n" for k in keys))


def remove_known_hosts(paths: Paths, fw: Firewall) -> None:
    pattern = known_hosts_pattern(fw)
    keep = [line for line in _read_known_hosts(paths).splitlines() if line and _WHITESPACE_RX.split(line)[0] != pattern]
    write_private_file(paths.known_hosts, "".join(f"{line}\n" for line in keep))


def new_pinned_key_records(keys: Iterable[HostKey], note: str) -> list[dict[str, Any]]:
    added = now_local()
    return [{"Type": k.type, "Fingerprint": k.fingerprint, "Added": added, "Note": note} for k in keys]
