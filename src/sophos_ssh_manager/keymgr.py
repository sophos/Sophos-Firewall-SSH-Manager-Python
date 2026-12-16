"""The manager key: creation, public key info, start-up health check.

Port of New-ManagerKey, Get-PublicKeyInfo, Test-KeyPresent and Test-KeyHealth.
"""

from __future__ import annotations

import os
import re
import socket
from dataclasses import dataclass
from datetime import date

from . import passstore
from .askpass import askpass_env
from .errors import ToolError
from .fsguard import read_private_text
from .keys import is_key_protected, ssh_fingerprint
from .native import last_line, run_native
from .paths import Paths
from .sshargs import SSH_KEYGEN

# Sophos Firewall admin key login: RSA 4096.
KEY_SPEC_ARGS = ("-t", "rsa", "-b", "4096")
KEY_LABEL = "RSA 4096"
PUB_TYPE = "ssh-rsa"
# The passphrase is 256 random bits, so brute force is infeasible regardless of rounds;
# rounds only cost CPU on every login. 32 is a sane middle.
KDF_ROUNDS = 32

_KEYGEN_INFO_RX = re.compile(r"([0-9]+) .*\(([A-Za-z0-9]+)\)\s*", re.ASCII)


@dataclass(frozen=True)
class KeyInfo:
    line: str
    type: str
    blob: str
    label: str
    fingerprint: str
    comment: str


def key_present(paths: Paths, store: passstore.PassStore) -> bool:
    return paths.key.is_file() and paths.pub.is_file() and store.exists()


def public_key_info(paths: Paths) -> KeyInfo:
    line = (read_private_text(paths.pub) or "").strip()
    parts = line.split(None, 2)
    if len(parts) < 2:
        raise ToolError(f"Public key file {paths.pub} is empty or damaged.")
    m = _KEYGEN_INFO_RX.fullmatch(run_native(SSH_KEYGEN, ["-l", "-f", str(paths.pub)]).out.strip())
    return KeyInfo(
        line=line,
        type=parts[0],
        blob=parts[1],
        label=f"{m.group(2)}-{m.group(1)}" if m else parts[0],
        fingerprint=ssh_fingerprint(parts[1]),
        comment=parts[2] if len(parts) > 2 else "",
    )


def is_key_file_protected(paths: Paths) -> bool:
    return is_key_protected(read_private_text(paths.key) or "")


def new_manager_key(paths: Paths, store: passstore.PassStore) -> KeyInfo:
    for f in (paths.key, paths.pub):
        f.unlink(missing_ok=True)
    store.delete()

    # 1) Random passphrase into the store. ssh-keygen pulls it through the askpass helper (never -N).
    store.save(passstore.new_passphrase())
    comment = f"sophos-ssh-manager@{socket.gethostname()} {date.today().isoformat()}"
    args = ["-q", *KEY_SPEC_ARGS, "-a", str(KDF_ROUNDS), "-C", comment, "-f", str(paths.key)]
    r = run_native(SSH_KEYGEN, args, askpass_env(paths, store), timeout=60)
    if r.exit != 0 or not paths.key.is_file():
        raise ToolError(
            f"Key creation failed: {last_line(r.err)}. Check that the data folder is writable, then start again."
        )

    # 2) Prove the key on disk is encrypted. If the helper failed, ssh-keygen would have saved it unencrypted.
    if not is_key_file_protected(paths):
        for f in (paths.key, paths.pub):
            f.unlink(missing_ok=True)
        raise ToolError("New key was not encrypted as expected and was deleted. Start again.")
    # ssh-keygen writes the .pub world-readable; the data folder is owner-only throughout.
    os.chmod(paths.key, 0o600)
    os.chmod(paths.pub, 0o600)
    return public_key_info(paths)


def check_key_health(paths: Paths, store: passstore.PassStore) -> KeyInfo:
    """Start-up self-test: key encrypted, the stored passphrase unlocks it, private matches public."""
    recover = (
        f"If you did not change it: delete the folder {paths.key_dir}, start the tool again to create a new key, "
        "then put the new public key on every firewall."
    )
    if not is_key_file_protected(paths):
        raise ToolError(f"Private key {paths.key} is not encrypted (tampered?). Refusing to run. {recover}")
    store.load()  # precise error first, e.g. a locked keychain
    r = run_native(SSH_KEYGEN, ["-y", "-f", str(paths.key)], askpass_env(paths, store), timeout=30)
    if r.exit != 0:
        raise ToolError(
            f"Cannot unlock the private key with the passphrase in the {store.description} - it belongs to another "
            f"user or machine. Log on as that user, or delete the folder {paths.key_dir} and start again "
            f"(new key on every firewall). ssh-keygen: {last_line(r.err)}"
        )
    info = public_key_info(paths)
    derived = r.out.split()
    if len(derived) < 2 or derived[1] != info.blob:
        raise ToolError(f"Public key file does not match the private key (tampered?). Refusing to run. {recover}")
    return info
