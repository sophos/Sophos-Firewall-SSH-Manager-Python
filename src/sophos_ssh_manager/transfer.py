"""Fleet file download (EXPERIMENTAL): one file from /log of every selected firewall to this computer.

Port of the download worker and the file transfer helpers of SophosFleetExec.ps1. SCP/SFTP on SFOS runs as the
Unix user admin (uid 1, gid 0), but /log is root-only. So the Advanced Shell (root) copies the file to
/tmp/ssm-xfer-<random> with mode 640 (group 0 = admin's group), scp fetches that copy, and the shell deletes it on
every path, with a fresh login if the first session is gone. scp writes <dest>.part; only a complete transfer
becomes <dest>.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .engine import SshSession, end_process, enter_advanced_shell, enter_menu, exit_menus
from .fleet import ExecResult, Live, login
from .fsguard import init_private_dir, new_owner_only_dir
from .native import kill_group, last_line
from .store import Firewall

DOWNLOAD_DIR = "/log"  # the only firewall folder downloads read from
FW_TMP = "/tmp"  # noqa: S108 - the firewall's /tmp, where only the temporary copy goes
TMP_RESERVE_KB = 524288  # the copy must leave 512 MB of /tmp free for the firewall's own services
# /tmp on SFOS is a tmpfs (RAM) of half the memory, so its free space can exceed the free memory: the copy must
# also leave this share of the firewall's memory available.
MEM_RESERVE_PCT = 20
_MAX_ERR = 4000

_NAME_RX = re.compile(r"[A-Za-z0-9._-]{1,128}", re.ASCII)
# Same names as the Windows edition, so a download works (and lands in the same folder) on every edition.
_WIN_RESERVED_RX = re.compile(r"(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(\..*)?", re.IGNORECASE | re.ASCII | re.DOTALL)
_CTRL_RX = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def is_transfer_name(name: str) -> bool:
    """A plain file name in DOWNLOAD_DIR. The allow-list keeps out paths, wildcards, shell characters (the name
    goes into an Advanced Shell line) and anything Windows cannot store as a file name."""
    return (_NAME_RX.fullmatch(name) is not None and name.strip(".") != "" and not name.endswith(".")
            and _WIN_RESERVED_RX.fullmatch(name) is None)


def transfer_folder_name(fw: Firewall) -> str:
    n = re.sub(r"[^A-Za-z0-9._ -]", "_", fw.name).strip(" .")
    if len(n) > 64:
        n = n[:64].rstrip(" .")
    if not n:
        n = re.sub(r"[^A-Za-z0-9.-]", "_", fw.host)
    return f"_{n}" if _WIN_RESERVED_RX.fullmatch(n) else n


def free_file_path(folder: Path, name: str, run_stamp: str) -> Path:
    """Never overwrite an earlier download: a taken name gets the run's time stamp before the extension."""
    p = folder / name
    if not os.path.lexists(p):
        return p
    base, ext = os.path.splitext(name)  # ".profile" -> (".profile", "")
    i = 1
    while True:
        p = folder / f"{base}-{run_stamp}{f'-{i}' if i > 1 else ''}{ext}"
        if not os.path.lexists(p):
            return p
        i += 1


@dataclass(frozen=True)
class TransferTarget:
    fw: Firewall
    folder: Path
    dest: Path


def transfer_plan(targets: list[Firewall], name: str, run_stamp: str, transfer_dir: Path) -> list[TransferTarget]:
    """One folder per firewall. Firewalls whose names map to the same folder (also by case: macOS file systems
    ignore it) get their Id prefix appended."""
    count: dict[str, int] = {}
    for fw in targets:
        k = transfer_folder_name(fw).lower()
        count[k] = count.get(k, 0) + 1
    plan = []
    for fw in targets:
        folder_name = transfer_folder_name(fw)
        if count[folder_name.lower()] > 1:
            folder_name += "_" + fw.id[:8]
        folder = transfer_dir / folder_name
        plan.append(TransferTarget(fw, folder, free_file_path(folder, name, run_stamp)))
    return plan


def make_folders(plan: list[TransferTarget]) -> None:
    for t in plan:
        new_owner_only_dir(t.folder)


def init_transfer_dir(transfer_dir: Path) -> str | None:
    """Downloads can hold configs, captures or keys. Returns a notice if the folder had to be repaired."""
    return init_private_dir(transfer_dir, "Transfer folder", "--transfer-path", "Earlier downloads may have been read.")


def format_size(n: int) -> str:
    if n >= 1 << 20:
        return f"{n / (1 << 20):,.1f} MB"
    if n >= 1 << 10:
        return f"{n / (1 << 10):,.1f} KB"
    return f"{n} bytes"


def stage_line(src: str, stage: str, max_bytes: int, tok: str) -> str:
    """Advanced Shell line that copies src to /tmp/<stage> and prints SSM_STAGE_2_<tok> ok|missing|toobig|nospace|
    nomem|fail. Size from stat, not wc -c: busybox wc reads the whole file (19 s for a 3.7 GB log on SFOS 23).
    -L: [ -f ] and cp follow a symlink, so the size must be the target's. wc -c only if stat fails or prints no
    number; $(( $(wc ...) )) drops busybox's leading blanks. No df or MemAvailable number = no such check.
    umask 077: cp would create the copy with the source's mode (often 644) until the chmod."""
    return (f"f='{src}'; t='/tmp/{stage}'; if [ ! -f \"$f\" ]; then w=missing; else "
            "s=$(stat -L -c %s \"$f\" 2>/dev/null) && [ \"$s\" -ge 0 ] 2>/dev/null || s=$(($(wc -c < \"$f\"))); "
            "a=$(df -Pk /tmp | { read -r x; read -r x x x a x; echo \"$a\"; }); "
            "ma=; mt=0; [ -r /proc/meminfo ] && while read -r k v x; do case $k in MemTotal:) mt=$v;; "
            "MemAvailable:) ma=$v;; esac; done < /proc/meminfo; "
            f"if [ $s -gt {max_bytes} ]; then w=toobig; "
            f"elif [ $((s / 1024 + {TMP_RESERVE_KB})) -gt \"$a\" ] 2>/dev/null; then w=nospace; "
            f"elif [ $((s / 1024 + mt * {MEM_RESERVE_PCT} / 100)) -gt \"$ma\" ] 2>/dev/null; then w=nomem; "
            "elif (umask 077; cp \"$f\" \"$t\") && chmod 640 \"$t\"; then w=ok; else w=fail; fi; fi; "
            f"echo \"SSM_STAGE_$((1+1))_{tok} $w\"")


def clean_line(stage: str, tok: str) -> str:
    return f"rm -f '/tmp/{stage}'; [ -e '/tmp/{stage}' ] || echo \"SSM_CLEAN_$((1+1))_{tok}\""


def _publish(part: Path, dest: Path) -> tuple[int, str]:
    """Makes the complete .part private and gives it its final name, never replacing a file that appeared there
    meanwhile. Returns size and SHA-256."""
    fd = os.open(part, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        os.fchmod(fd, 0o600)
        h = hashlib.sha256()
        while chunk := f.read(1 << 20):
            h.update(chunk)
        size = os.fstat(fd).st_size
    try:
        os.link(part, dest)
        part.unlink()
    except FileExistsError:
        raise
    except OSError:  # file system without hard links
        if os.path.lexists(dest):
            raise FileExistsError(dest) from None
        os.rename(part, dest)
    return size, h.hexdigest()


def _size(path: Path) -> int | None:
    try:
        return os.stat(path, follow_symlinks=False).st_size
    except FileNotFoundError:
        return None


class _ErrReader(threading.Thread):
    """Drains scp's stderr, so a chatty scp never blocks on a full pipe. Keeps the first _MAX_ERR bytes."""

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        super().__init__(daemon=True)
        self.proc, self.data = proc, bytearray()

    def run(self) -> None:
        if self.proc.stderr is None:
            return
        try:
            while chunk := self.proc.stderr.read(4096):
                if len(self.data) < _MAX_ERR:
                    self.data += chunk[: _MAX_ERR - len(self.data)]
        except (OSError, ValueError):
            pass


def run_download(
    src: str, dest: Path, open_session: Callable[[Callable[[str], None]], SshSession],
    start_scp: Callable[[str, Path], subprocess.Popen[bytes]], timeout: int, transfer_timeout: int, max_bytes: int,
    live: Live,
) -> ExecResult:
    """Downloads src (DOWNLOAD_DIR/<name>) from one firewall to dest. start_scp(remote, local) starts scp.
    Status: OK, STOPPED, NOTRUN (stopped before the copy), FAIL (login, menu, missing, too big, copy, transfer)."""
    if not (src.startswith(DOWNLOAD_DIR + "/") and is_transfer_name(src[len(DOWNLOAD_DIR) + 1 :])):
        raise ValueError(f"not a download path: {src}")
    started = time.monotonic()
    r = ExecResult()
    if live.stop:
        r.status, r.reason = "NOTRUN", "Not run: stop pressed while this firewall was still queued. Nothing copied."
        return r
    tok = uuid.uuid4().hex[:12]
    stage = "ssm-xfer-" + uuid.uuid4().hex[:12]
    part = dest.with_name(dest.name + ".part")
    remote = f"{FW_TMP}/{stage}"

    def quiet(_text: str) -> None:
        pass  # no command output to mirror: live.tail carries the progress

    def try_remove(cs: SshSession) -> bool:
        cs.send_line(clean_line(stage, tok))
        gone = cs.wait_for("SSM_CLEAN_2_" + tok, timeout) is not None
        exit_menus(cs, 2)
        return gone

    def remove_stage() -> bool:
        """True once /tmp/<stage> is gone. Reuses the open shell; if that one is gone (e.g. force stop), logs in
        again."""
        try:
            if not (s.eof or s.exited()) and try_remove(s):
                return True
            if not (s.eof or s.exited(0.5)):
                return False  # the shell answered, but the copy is still there
            fresh = open_session(quiet)
            try:
                m = enter_menu(fresh, timeout)
                return m is not None and enter_advanced_shell(fresh, m, timeout) and try_remove(fresh)
            finally:
                fresh.close()
        except Exception:  # noqa: BLE001 - a failed clean-up is reported with the file name, never raised
            return False

    live.start, live.state = time.time(), "connect"
    s = open_session(quiet)
    live.session = s
    proc: subprocess.Popen[bytes] | None = None
    staged = in_shell = False
    try:
        if login(s, live, timeout, r, "Nothing copied.") is None:
            return r
        in_shell = True
        if live.stop:
            r.status, r.reason = "NOTRUN", "Not run: stop pressed during login. Nothing copied."
            return r

        live.state, live.mark, live.tail = "copy", 0, f"copying {src} to /tmp"
        staged = True
        s.send_line(stage_line(src, stage, max_bytes, tok))
        until = time.monotonic() + transfer_timeout
        hit = None
        while not hit and not s.eof and not live.stop and time.monotonic() < until:
            hit = s.wait_for(rf"SSM_STAGE_2_{tok} (?P<w>\w+)", 1.0)
        w = hit.group("w") if hit else ""
        if not hit and not s.eof:
            s.send_raw("\x03")  # interrupt cp, the clean-up follows
        if w != "ok":
            refused = {
                "missing": f"File not found on the firewall: {src}",
                "toobig": f"File larger than {format_size(max_bytes)} (--max-download-mb) - nothing copied.",
                "nospace": "Not enough free space in /tmp on the firewall (the copy must leave 512 MB free) - "
                           "nothing copied.",
                "nomem": f"Not enough free memory on the firewall (/tmp is in RAM; the copy must leave "
                         f"{MEM_RESERVE_PCT}% of its memory available) - nothing copied.",
                "fail": "Copy to /tmp failed on the firewall (disk full?) - nothing downloaded.",
            }
            if w in refused:
                r.reason = refused[w]
            elif live.stop:
                r.status, r.reason = "STOPPED", "Stopped by user while copying to /tmp - nothing downloaded."
            elif s.eof:
                r.reason = "Session closed while copying to /tmp - nothing downloaded."
            else:
                r.reason = (f"Copy to /tmp did not finish within {transfer_timeout}s (--transfer-timeout) - nothing "
                            "downloaded.")
            return r
        if live.stop:
            r.status, r.reason = "STOPPED", "Stopped by user before the download - nothing downloaded."
            return r

        live.state, live.tail = "download", ""
        part.unlink(missing_ok=True)
        proc = start_scp(remote, part)
        err = _ErrReader(proc)
        err.start()
        until = time.monotonic() + transfer_timeout
        abort = None
        while True:
            try:
                proc.wait(timeout=0.25)
                break
            except subprocess.TimeoutExpired:
                pass
            got = _size(part)
            if got is not None:
                live.tail = f"{format_size(got)} received"
            if live.stop:
                abort = "Stopped by user"
            elif got is not None and got > max_bytes:
                abort = f"File larger than {format_size(max_bytes)} (--max-download-mb)"
            elif time.monotonic() > until:
                abort = f"Not complete within {transfer_timeout}s (--transfer-timeout)"
            if abort:
                break
        kill_group(proc)  # an ended scp's ssh child may still hold the stderr pipe open
        proc.wait()
        err.join(3.0)
        line = last_line(_CTRL_RX.sub("", err.data.decode("utf-8", "replace")))
        if abort:
            r.status = "STOPPED" if live.stop else "FAIL"
            r.reason = f"{abort} - transfer aborted, partial file deleted."
            return r
        got = _size(part)
        # A fast transfer can finish between two size polls.
        if got is not None and got > max_bytes:
            r.reason = f"File larger than {format_size(max_bytes)} (--max-download-mb) - partial file deleted."
            return r
        if proc.returncode == 0 and got is not None:
            live.state = "verify"
            try:
                size, sha = _publish(part, dest)
            except FileExistsError:
                r.reason = f"{dest} appeared during the download - kept it, the new copy was deleted."
                return r
            r.file, r.size, r.sha256 = str(dest), size, sha
            r.status = "OK"
            r.output = f"saved {dest.name}  ({format_size(size)}, SHA-256 {sha[:16]}...)"
            return r
        r.reason = f"Download failed: {line}" if line else f"Download failed, scp exit code {proc.returncode}."
        return r
    finally:
        if proc:
            end_process(proc)
        try:
            part.unlink(missing_ok=True)
        except OSError:
            pass
        if staged:
            live.state = "cleanup"
            if not remove_stage():
                r.leftover = remote
                r.reason = (f"{r.reason} Temporary copy {remote} could not be deleted on the firewall: remove it in "
                            f"the Advanced Shell (rm {remote}).").strip()
        elif in_shell and not s.exited():
            exit_menus(s, 2)
        s.close()
        r.ms = int((time.monotonic() - started) * 1000)
