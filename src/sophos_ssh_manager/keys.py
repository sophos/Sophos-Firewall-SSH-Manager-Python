"""SSH wire format, fingerprints, key protection check, scanned host keys.

Port of Read-SshString, Get-SshFingerprint, Get-PrivateKeyProtection, Test-KeyProtected and the
parsing part of Get-HostKeys. Key creation: keymgr.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass

ALLOWED_HOST_KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")
PROTECTED_CIPHERS = ("aes256-ctr", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com")

_PRIVATE_KEY_RX = re.compile(
    r"-----BEGIN OPENSSH PRIVATE KEY-----([A-Za-z0-9+/=\s]+)-----END OPENSSH PRIVATE KEY-----", re.ASCII
)
_MAGIC = b"openssh-key-v1\x00"
_SCAN_LINE_RX = re.compile(r"\S+\s+(\S+)\s+([A-Za-z0-9+/]+={0,2})\s*", re.ASCII)
_WHITESPACE_RX = re.compile(r"\s+", re.ASCII)


@dataclass(frozen=True)
class HostKey:
    type: str
    blob: str  # base64
    fingerprint: str


@dataclass(frozen=True)
class KeyProtection:
    cipher: str
    kdf: str | None


def read_ssh_string(data: bytes, at: int) -> str | None:
    """SSH wire string at offset: uint32 big-endian length + bytes. None when out of bounds."""
    if at < 0 or at + 4 > len(data):
        return None
    length = int.from_bytes(data[at : at + 4], "big")
    # Windows reads the length as a signed int32; a set high bit means "invalid" there too.
    if length >= 0x80000000 or at + 4 + length > len(data):
        return None
    return data[at + 4 : at + 4 + length].decode("ascii", "replace")


def ssh_fingerprint(blob_b64: str) -> str:
    """SHA256:... as printed by ssh-keygen -l."""
    digest = hashlib.sha256(base64.b64decode(blob_b64, validate=True)).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def private_key_protection(text: str) -> KeyProtection | None:
    """Cipher and KDF from the openssh-key-v1 header. Proves whether the key on disk is encrypted."""
    m = _PRIVATE_KEY_RX.search(text)
    if not m:
        return None
    try:
        data = base64.b64decode(_WHITESPACE_RX.sub("", m.group(1)), validate=True)
    except (binascii.Error, ValueError):
        return None
    if not data.startswith(_MAGIC):
        return None
    cipher = read_ssh_string(data, len(_MAGIC))
    if cipher is None:
        return None
    return KeyProtection(cipher, read_ssh_string(data, len(_MAGIC) + 4 + len(cipher)))


def is_key_protected(text: str) -> bool:
    p = private_key_protection(text)
    return p is not None and p.kdf == "bcrypt" and p.cipher in PROTECTED_CIPHERS


def parse_scanned_host_keys(text: str) -> list[HostKey]:
    """Host keys from the scratch known_hosts that ssh wrote during the scan. Anything odd is dropped."""
    keys = []
    for line in text.splitlines():
        m = _SCAN_LINE_RX.fullmatch(line)
        if not m:
            continue
        key_type, b64 = m.group(1), m.group(2)
        if key_type not in ALLOWED_HOST_KEY_TYPES:
            continue
        try:
            blob = base64.b64decode(b64, validate=True)
        except (binascii.Error, ValueError):
            continue
        if read_ssh_string(blob, 0) != key_type:  # declared type must match the blob
            continue
        keys.append(HostKey(key_type, b64, ssh_fingerprint(b64)))
    return keys
