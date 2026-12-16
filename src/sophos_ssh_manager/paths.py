"""Where the tool keeps its files, per platform. Port of $Script:Paths."""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from .errors import ToolError

APP_DIR = "sophos-ssh-manager"

# ssh expands %tokens and ${VAR} in IdentityFile and UserKnownHostsFile, and the -o value is
# tokenized with quotes and backslashes: a data path containing any of these would point ssh elsewhere.
_SSH_UNSAFE_RX = re.compile(r"[\"\\%$\x00-\x1f\x7f]", re.ASCII)


def _xdg(env: Mapping[str, str], name: str, fallback: Path) -> Path:
    value = env.get(name, "")
    # XDG spec: relative values are invalid and must be ignored.
    return Path(value) if value and os.path.isabs(value) else fallback


def default_data_dir(
    platform: str = sys.platform, env: Mapping[str, str] = os.environ, home: Path | None = None
) -> Path:
    home = home or Path.home()
    if platform == "darwin":
        return home / "Library" / "Application Support" / APP_DIR
    return _xdg(env, "XDG_DATA_HOME", home / ".local" / "share") / APP_DIR


def default_log_dir(
    platform: str = sys.platform, env: Mapping[str, str] = os.environ, home: Path | None = None
) -> Path:
    home = home or Path.home()
    if platform == "darwin":
        return home / "Library" / "Logs" / APP_DIR
    return _xdg(env, "XDG_STATE_HOME", home / ".local" / "state") / APP_DIR / "logs"


def default_transfer_dir(
    platform: str = sys.platform, env: Mapping[str, str] = os.environ, home: Path | None = None
) -> Path:
    """Fleet downloads (log files from the firewalls): next to the fleet logs, owner-only like them."""
    home = home or Path.home()
    if platform == "darwin":
        return home / "Library" / "Logs" / APP_DIR / "transfer"
    return _xdg(env, "XDG_STATE_HOME", home / ".local" / "state") / APP_DIR / "transfer"


def is_ssh_safe_path(path: Path) -> bool:
    return path.is_absolute() and not _SSH_UNSAFE_RX.search(str(path))


@dataclass(frozen=True)
class Paths:
    """Same file names as the Windows edition, so firewalls.json and known_hosts import unchanged."""

    root: Path
    key_dir: Path
    key: Path
    pub: Path
    known_hosts: Path
    known_hosts_scan: Path
    firewalls: Path

    @classmethod
    def under(cls, root: Path | str) -> Paths:
        # abspath, not realpath: a link at the data folder itself is refused later, not resolved here.
        root = Path(os.path.abspath(root))
        if not is_ssh_safe_path(root):
            raise ToolError(
                f"Data folder path {str(root)!r} contains a character ssh would interpret "
                '(" \\ % $ or a control character). Choose another folder with --data-path.'
            )
        key_dir = root / "key"
        return cls(
            root=root,
            key_dir=key_dir,
            key=key_dir / "id_sshmgr",
            pub=key_dir / "id_sshmgr.pub",
            known_hosts=root / "known_hosts",
            known_hosts_scan=root / "known_hosts.scan",
            firewalls=root / "firewalls.json",
        )
