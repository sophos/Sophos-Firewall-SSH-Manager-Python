"""Per-platform permission facts the mode bits do not show.

macOS: extended ACL entries (chmod +a) can grant access to others while the mode says 0600;
os.stat does not report them. Linux: a POSIX ACL's mask is the group bits of the mode, so
clearing the group bits already disables named ACL entries; nothing extra to do.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from .native import run_native

LS = "/bin/ls"
CHMOD = "/bin/chmod"

_ACL_ENTRY_RX = re.compile(r"\s*[0-9]+: ", re.ASCII)

# Groups allowed to write the tool and its interpreter, like BUILTIN\Administrators on Windows.
# python.org installs on macOS as root:admin with group write.
_TRUSTED_GIDS = {"darwin": frozenset({0, 80}), "linux": frozenset({0})}


def trusted_gids(platform: str = sys.platform) -> frozenset[int]:
    return _TRUSTED_GIDS.get(platform, frozenset({0}))


def inspect_command(platform: str = sys.platform) -> str:
    """Shell command for the user to see who has access, ACL entries included."""
    return "ls -laeR" if platform == "darwin" else "ls -laR"


def has_extended_acl(path: Path, platform: str = sys.platform) -> bool:
    if platform != "darwin":
        return False
    # -e lists ACL entries as " 0: user:x allow read" lines under the item. The '+' after the
    # mode is not reliable: ls shows '@' instead when the item also has extended attributes.
    out = run_native(LS, ["-led", "--", str(path)]).out
    return any(_ACL_ENTRY_RX.match(line) for line in out.splitlines()[1:])


def clear_extended_acl(path: Path, platform: str = sys.platform) -> None:
    if platform != "darwin":
        return
    run_native(CHMOD, ["-N", "--", str(path)])
