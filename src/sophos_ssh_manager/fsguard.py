"""Owner-only data folder, private file writes, script write risk.

Port of Set-OwnerOnlyAcl / Test-OwnerOnlyAcl / Initialize-OwnerOnlyDir / Write-Utf8File / Get-ScriptWriteRisk.
POSIX only: modes and owner uid instead of NTFS ACLs, plus macOS extended ACLs (acl module).
"""

from __future__ import annotations

import errno
import grp
import os
import pwd
import stat
import sys
import sysconfig
from collections.abc import Iterable
from pathlib import Path

from . import acl
from .errors import ToolError, UnsafePathError

LINK_REFUSAL = (
    "is a link or not a plain file or folder. Refusing to run (a link can redirect your key files). "
    "Replace it with a normal folder or file."
)

_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
# Far above any real firewalls.json, known_hosts or job file. A larger file (e.g. in a copied Windows folder)
# is refused instead of being read into memory whole.
MAX_PRIVATE_FILE = 16 * 1024 * 1024


def _open_nofollow(path: Path, name: str | Path, dir_fd: int | None = None) -> int:
    try:
        return os.open(name, _OPEN_FLAGS, dir_fd=dir_fd)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise UnsafePathError(f"{path} {LINK_REFUSAL}") from None
        raise


def _user_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def _secure_fd(fd: int, path: Path) -> bool:
    """Makes one item owner-only. Returns True if it had to be repaired."""
    st = os.fstat(fd)
    if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
        raise UnsafePathError(f"{path} {LINK_REFUSAL}")
    if st.st_uid != os.getuid():
        # Cannot be repaired without root, and root-owned files here mean someone else wrote them.
        raise UnsafePathError(
            f"{path} belongs to {_user_name(st.st_uid)}, not to you. Refusing to run. "
            f"Check who changed it, then: sudo chown -R {_user_name(os.getuid())} \"{path}\""
        )
    repaired = False
    if st.st_mode & 0o077:
        os.fchmod(fd, stat.S_IMODE(st.st_mode) & 0o700)
        repaired = True
    if acl.has_extended_acl(path):
        acl.clear_extended_acl(path)
        repaired = True
    return repaired


def _secure_tree(dir_fd: int, dir_path: Path) -> int:
    fixed = 0
    with os.scandir(dir_fd) as entries:
        for entry in entries:
            path = dir_path / entry.name
            st = entry.stat(follow_symlinks=False)
            if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                raise UnsafePathError(f"{path} {LINK_REFUSAL}")
            fd = _open_nofollow(path, entry.name, dir_fd=dir_fd)
            try:
                fixed += _secure_fd(fd, path)
                if stat.S_ISDIR(st.st_mode):
                    fixed += _secure_tree(fd, path)
            finally:
                os.close(fd)
    return fixed


def new_owner_only_dir(path: Path) -> bool:
    """Creates path with mode 0700 if missing. Returns True if it was created."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        return False
    # Fresh folder: entries inherited from the parent are not a sign of tampering, so not counted.
    acl.clear_extended_acl(path)
    return True


def initialize_owner_only_dir(path: Path) -> int:
    """Creates path, or verifies (and repairs) that it and everything below is accessible by this user only.

    Returns the number of repaired items. Links anywhere below are refused, never followed.
    """
    new_owner_only_dir(path)
    fd = _open_nofollow(path, path)
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise UnsafePathError(f"{path} is not a folder. Refusing to run.")
        return int(_secure_fd(fd, path)) + _secure_tree(fd, path)
    finally:
        os.close(fd)


def init_private_dir(path: Path, what: str, option: str, exposed: str) -> str | None:
    """Folders with command output or downloads: same owner-only rule as the data folder (repaired, not just
    warned). Returns a notice if it had to be repaired."""
    try:
        fixed = initialize_owner_only_dir(path)
    except (UnsafePathError, OSError) as e:
        raise UnsafePathError(f"{what} {path}: {e} Fix its permissions, or start with {option} <folder>.") from None
    return f"{what} {path} was readable by other accounts; now restricted to you. {exposed}" if fixed else None


def write_private_file(path: Path, text: str) -> None:
    """Atomic replace with mode 0600. A reader sees the old or the new file, never none or half of one."""
    # Per-process temp name: the dashboard and a scheduled run may write the same file.
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(tmp, flags, 0o600)
    except FileExistsError:
        os.unlink(tmp)  # left over by a crashed run with the same pid
        fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(text.encode("utf-8"))
            f.flush()
            os.fsync(f.fileno())
        # rename never follows a link at the target: a planted link is replaced, not written through.
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    _fsync_dir(path.parent)


def _fsync_dir(path: Path) -> None:
    """Makes the rename itself durable: after a power loss the folder holds the new file, not none."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass  # some file systems refuse fsync on a folder; the data itself is already synced
    finally:
        os.close(fd)


def read_private_text(path: Path) -> str | None:
    """File content, or None if missing. Refuses links. utf-8-sig: files from the Windows edition may carry a BOM."""
    try:
        fd = _open_nofollow(path, path)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise UnsafePathError(f"{path} {LINK_REFUSAL}")
        data = f.read(MAX_PRIVATE_FILE + 1)
    if len(data) > MAX_PRIVATE_FILE:
        raise ToolError(f"{path} is larger than {MAX_PRIVATE_FILE // (1024 * 1024)} MB. Refusing to read it.")
    return data.decode("utf-8-sig")


def _is_user_private_group(gid: int, user: str) -> bool:
    try:
        g = grp.getgrgid(gid)
    except KeyError:
        return False
    return g.gr_name == user and set(g.gr_mem) <= {user}


def _writers(path: Path, uid: int, user: str, trusted: frozenset[int]) -> list[str]:
    st = os.stat(path)
    who = []
    if st.st_uid not in (uid, 0):
        who.append(_user_name(st.st_uid))
    if st.st_mode & stat.S_IWGRP and st.st_gid not in trusted and not _is_user_private_group(st.st_gid, user):
        try:
            who.append("group " + grp.getgrgid(st.st_gid).gr_name)
        except KeyError:
            who.append(f"group {st.st_gid}")
    if st.st_mode & stat.S_IWOTH:
        who.append("everyone")
    return who


def script_write_risk(paths: Iterable[Path], tool_dir: Path, platform: str = sys.platform) -> str | None:
    """One-line warning if others can change the tool or its interpreter, else None.

    Whoever can change these files runs code as this user, with the firewall key.
    """
    uid = os.getuid()
    user = _user_name(uid)
    trusted = acl.trusted_gids(platform)
    bad: dict[str, None] = {}  # ordered set
    first: Path | None = None
    for path in paths:
        for who in _writers(path, uid, user, trusted):
            bad.setdefault(who)
            first = first or path
    if not bad:
        return None
    return (
        f"Others can edit the tool or its Python ({', '.join(bad)}; e.g. {first}) and so run code as you "
        f"with the firewall key. Move the folder {tool_dir} to one only you can write, e.g. under {Path.home()}."
    )


PACKAGE_DIR = Path(__file__).resolve().parent
TOOL_DIR = PACKAGE_DIR.parent.parent


def tool_files(package_dir: Path = PACKAGE_DIR) -> list[Path]:
    """The launcher, the package and the interpreter running it: everything that executes as this user."""
    tool_dir = package_dir.parent.parent
    files = [tool_dir, tool_dir / "sophos-ssh-manager", package_dir.parent, package_dir]
    files += sorted(package_dir.glob("*.py"))
    files += [Path(os.path.realpath(sys.executable)), Path(sysconfig.get_path("stdlib"))]
    return [p for p in files if p.exists()]


def tool_write_risk() -> str | None:
    """script_write_risk of this very installation."""
    return script_write_risk(tool_files(), TOOL_DIR)
