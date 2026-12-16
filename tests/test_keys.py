"""Read-SshString cases from the Windows repo, plus fingerprint, key protection and host key scan parsing."""

import base64
import unittest

from sophos_ssh_manager.keys import (
    is_key_protected,
    parse_scanned_host_keys,
    private_key_protection,
    read_ssh_string,
    ssh_fingerprint,
)

# Throwaway public keys; fingerprints as printed by ssh-keygen -l -E sha256.
ED25519 = "AAAAC3NzaC1lZDI1NTE5AAAAIOgFd+rVoIMEEJFPIu/saWJ3TrbDSETXYXasPAoNhLbx"
ED25519_FP = "SHA256:+Bm4dq/9PYLiYprAH0y4qvcEoMc20+a1OZADuQ3Jl0E"
ECDSA = (
    "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHi4YiJDE9UT6yJi8J2D9Uty92tkRHkYZ7vNAK2GgG1Y+ZpznHRR8Zqy"
    "M8NqWJJ9ksvNDXW3tAwGRRGCFEwd6EA="
)
ECDSA_FP = "SHA256:pqR9fa78oz92zZ3I/ZTfuWm8yKr4Ef3RT+vYRAem4XI"


def wire(s: str) -> bytes:
    b = s.encode("ascii")
    return len(b).to_bytes(4, "big") + b


def private_key(cipher: str, kdf: str, magic: bytes = b"openssh-key-v1\x00") -> str:
    body = base64.b64encode(magic + wire(cipher) + wire(kdf) + wire("") + b"\x00\x00\x00\x01").decode("ascii")
    lines = [body[i : i + 70] for i in range(0, len(body), 70)]
    return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END OPENSSH PRIVATE KEY-----\n"


class ReadSshStringTests(unittest.TestCase):
    def test_reads_the_string_at_offset_0(self) -> None:
        self.assertEqual(read_ssh_string(wire("aes256-ctr"), 0), "aes256-ctr")

    def test_reads_the_next_string_after_the_first(self) -> None:
        self.assertEqual(read_ssh_string(wire("aes256-ctr") + wire("bcrypt"), 14), "bcrypt")

    def test_reads_an_empty_string(self) -> None:
        self.assertEqual(read_ssh_string(wire(""), 0), "")

    def test_returns_none_when_the_length_field_is_cut_off(self) -> None:
        self.assertIsNone(read_ssh_string(bytes([0, 0, 1]), 0))

    def test_returns_none_when_the_length_points_past_the_end(self) -> None:
        self.assertIsNone(read_ssh_string(bytes([0, 0, 0, 9, 65, 66]), 0))

    def test_returns_none_for_a_negative_length(self) -> None:
        self.assertIsNone(read_ssh_string(bytes([255, 255, 255, 255, 65]), 0))

    def test_returns_none_when_the_offset_is_past_the_end(self) -> None:
        self.assertIsNone(read_ssh_string(wire("x"), 10))


class FingerprintTests(unittest.TestCase):
    def test_matches_ssh_keygen(self) -> None:
        self.assertEqual(ssh_fingerprint(ED25519), ED25519_FP)
        self.assertEqual(ssh_fingerprint(ECDSA), ECDSA_FP)


class KeyProtectionTests(unittest.TestCase):
    def test_encrypted_key_is_protected(self) -> None:
        for cipher in ["aes256-ctr", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"]:
            with self.subTest(cipher=cipher):
                self.assertTrue(is_key_protected(private_key(cipher, "bcrypt")))

    def test_reads_cipher_and_kdf(self) -> None:
        p = private_key_protection(private_key("aes256-ctr", "bcrypt"))
        self.assertIsNotNone(p)
        assert p is not None
        self.assertEqual((p.cipher, p.kdf), ("aes256-ctr", "bcrypt"))

    def test_rejects(self) -> None:
        cases = [
            (private_key("none", "none"), "unencrypted"),
            (private_key("aes128-ctr", "bcrypt"), "weak cipher"),
            (private_key("aes256-ctr", "none"), "no KDF"),
            (private_key("aes256-ctr", "bcrypt", magic=b"openssh-key-v2\x00"), "wrong magic"),
            ("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n", "PEM format"),
            ("", "empty"),
        ]
        for text, why in cases:
            with self.subTest(why=why):
                self.assertFalse(is_key_protected(text))


class ScannedHostKeyTests(unittest.TestCase):
    def test_parses_ssh_written_lines(self) -> None:
        keys = parse_scanned_host_keys(f"fw01 ssh-ed25519 {ED25519}\n[fw01]:2222 ecdsa-sha2-nistp256 {ECDSA}\n")
        self.assertEqual([(k.type, k.fingerprint) for k in keys],
                         [("ssh-ed25519", ED25519_FP), ("ecdsa-sha2-nistp256", ECDSA_FP)])

    def test_drops(self) -> None:
        cases = [
            (f"fw01 ecdsa-sha2-nistp256 {ED25519}", "declared type does not match the blob"),
            (f"fw01 ssh-dss {ED25519}", "type not allowed"),
            ("fw01 ssh-ed25519 AAAA*", "not base64"),
            ("fw01 ssh-ed25519 AAAAC3Nza", "bad padding"),
            (f"fw01 ssh-ed25519 {ED25519} extra", "trailing field"),
            (f"# fw01 ssh-ed25519 {ED25519}", "comment"),
        ]
        for line, why in cases:
            with self.subTest(why=why):
                self.assertEqual(parse_scanned_host_keys(line), [])


if __name__ == "__main__":
    unittest.main()
