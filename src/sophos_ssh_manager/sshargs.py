"""One hardened argument set for every ssh and scp call. Port of Get-SupportedAlgorithms, Get-BaseSshArgs,
Get-KeyLoginArgs, Get-SshArgLine, Get-ScpDownloadArgLine and the argument part of Get-HostKeys.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from pathlib import Path

from .errors import ToolError
from .native import run_native
from .paths import Paths, is_ssh_safe_path
from .store import Firewall
from .validate import is_valid_host, is_valid_port, is_valid_user

# Absolute paths only: never resolve ssh via PATH. Same location on Linux and macOS.
SSH = "/usr/bin/ssh"
SCP = "/usr/bin/scp"
SSH_KEYGEN = "/usr/bin/ssh-keygen"
MIN_SSH_VERSION = (8, 4)

# Sophos Firewall admin key login uses RSA.
# Signatures restricted to SHA-2, never SHA-1 'ssh-rsa'.
PUBKEY_SIG_ALGS = "rsa-sha2-512,rsa-sha2-256"

# ssh option -> (ssh -Q query, preference list). Modern only; intersected with what the local client supports.
PREF_ALGOS: dict[str, tuple[str, tuple[str, ...]]] = {
    "KexAlgorithms": ("kex", (
        "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
        "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp521", "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp256", "diffie-hellman-group18-sha512", "diffie-hellman-group16-sha512",
    )),
    # AES-GCM first: not affected by Terrapin (CVE-2023-48795) when either side lacks strict KEX.
    "Ciphers": ("cipher", (
        "aes256-gcm@openssh.com", "aes128-gcm@openssh.com", "chacha20-poly1305@openssh.com",
        "aes256-ctr", "aes192-ctr", "aes128-ctr",
    )),
    "MACs": ("mac", (
        "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "umac-128-etm@openssh.com",
        "hmac-sha2-512", "hmac-sha2-256",
    )),
    "HostKeyAlgorithms": ("key-sig", (
        "ssh-ed25519", "ecdsa-sha2-nistp521", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp256",
        "rsa-sha2-512", "rsa-sha2-256",
    )),
}

_VERSION_RX = re.compile(r"OpenSSH_(?:for_Windows_)?([0-9]+)\.([0-9]+)", re.ASCII)


def parse_ssh_version(text: str) -> tuple[int, int] | None:
    m = _VERSION_RX.search(text)
    return (int(m.group(1)), int(m.group(2))) if m else None


def select_algorithms(query: Callable[[str], str]) -> dict[str, str]:
    """Preference lists intersected with `ssh -Q <query>` output, preference order kept."""
    algos = {}
    for option, (q, preferred) in PREF_ALGOS.items():
        have = set(query(q).split())
        algos[option] = ",".join(a for a in preferred if a in have)
        # An empty list would drop the -o option and let ssh fall back to its defaults (hmac-sha1, umac-64).
        if not algos[option]:
            raise ToolError(f"This OpenSSH client is too old (no modern {option}). Update OpenSSH.")
    return algos


def query_algorithms() -> dict[str, str]:
    return select_algorithms(lambda q: run_native(SSH, ["-Q", q]).out)


def base_ssh_args(
    user: str, port: int, known_hosts: Path, strict_mode: str, timeout: int, algos: Mapping[str, str]
) -> list[str]:
    """Options every ssh call starts with. Validates its inputs: these end up on an ssh command line."""
    if not is_valid_user(user) or not is_valid_port(port):
        raise ValueError("invalid user or port")
    if strict_mode not in ("yes", "accept-new"):  # never "no"
        raise ValueError(f"invalid StrictHostKeyChecking mode: {strict_mode}")
    if not is_ssh_safe_path(known_hosts):
        raise ValueError(f"unsafe known_hosts path: {known_hosts}")
    if set(algos) != set(PREF_ALGOS) or not all(algos.values()):
        raise ValueError("algorithm lists missing")
    args = [
        "-F", "none",  # ignore any user/system ssh_config; also drops Apple's UseKeychain
        # -o, not -l / -p: scp reads -l as a bandwidth limit and wants -P for the port.
        "-o", f"User={user}", "-o", f"Port={port}",
        "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "AddKeysToAgent=no",
        "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
        "-o", "HostbasedAuthentication=no", "-o", "GSSAPIAuthentication=no",
        # Quoted: ssh config syntax, the macOS data folder contains a space.
        "-o", f"StrictHostKeyChecking={strict_mode}", "-o", f'UserKnownHostsFile="{known_hosts}"',
        "-o", "GlobalKnownHostsFile=none", "-o", "CheckHostIP=no", "-o", "UpdateHostKeys=no",
        "-o", "VerifyHostKeyDNS=no", "-o", "HashKnownHosts=no",
        "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes", "-o", "Tunnel=no",
        "-o", "PermitLocalCommand=no", "-o", "ControlMaster=no", "-o", "ControlPath=none",
        "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
        "-o", f"ConnectTimeout={timeout}", "-o", "ConnectionAttempts=1",
        "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3", "-o", "LogLevel=ERROR",
    ]
    for option in PREF_ALGOS:
        args += ["-o", f"{option}={algos[option]}"]
    return args


def _checked_host(fw: Firewall) -> str:
    if not is_valid_host(fw.host):
        raise ValueError("invalid host")
    return fw.host


def _key_login_args(fw: Firewall, paths: Paths, timeout: int, algos: Mapping[str, str]) -> list[str]:
    return [
        *base_ssh_args(fw.user, fw.port, paths.known_hosts, "yes", timeout, algos),
        "-i", str(paths.key),
        "-o", "BatchMode=no",  # must be 'no' so askpass may unlock the key
        "-o", "PubkeyAuthentication=yes", "-o", "PreferredAuthentications=publickey",
        "-o", f"PubkeyAcceptedAlgorithms={PUBKEY_SIG_ALGS}",
    ]


def login_ssh_args(fw: Firewall, paths: Paths, timeout: int, algos: Mapping[str, str]) -> list[str]:
    """Key login with a terminal, for the session engine (checks and fleet command)."""
    host = _checked_host(fw)
    return [*_key_login_args(fw, paths, timeout, algos), "-o", "RequestTTY=force", "-o", "EscapeChar=none", "--", host]


_REMOTE_PATH_RX = re.compile(r"/[A-Za-z0-9._/-]{1,250}", re.ASCII)


def scp_download_args(fw: Firewall, paths: Paths, timeout: int, algos: Mapping[str, str], remote: str,
                      local: Path) -> list[str]:
    """scp of one remote file with the same key, pinned host key and options as the sessions. SFTP mode (scp's
    default since OpenSSH 9.0): the remote path is never parsed by a shell on the firewall. -S: scp would otherwise
    start whichever ssh it finds in PATH. No -q: it would also hide ssh's errors."""
    host = _checked_host(fw)
    if not _REMOTE_PATH_RX.fullmatch(remote):
        raise ValueError(f"unsafe remote path: {remote}")
    # Absolute: scp reads a local argument with ":" before the first "/" as a remote one.
    if not local.is_absolute():
        raise ValueError(f"not an absolute path: {local}")
    target = f"[{host}]" if ":" in host else host
    return [*_key_login_args(fw, paths, timeout, algos), "-S", SSH, "--", f"{target}:{remote}", str(local)]


def scan_ssh_args(fw: Firewall, scan_file: Path, timeout: int, algos: Mapping[str, str]) -> list[str]:
    """Fetch the presented host key with every auth method off, so no credential is offered.

    Not ssh-keyscan: same client and algorithms as the checks, so the pinned key is the one they will see.
    """
    host = _checked_host(fw)
    return [
        *base_ssh_args(fw.user, fw.port, scan_file, "accept-new", timeout, algos),
        "-o", "BatchMode=yes", "-o", "PubkeyAuthentication=no", "-T", "--", host, "exit",
    ]
