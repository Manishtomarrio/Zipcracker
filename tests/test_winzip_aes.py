"""Tests for the WinZip AES backend."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zipcrack import archive, winzip_aes
from tests.fixtures import make_aes_zip


def _aes_available() -> bool:
    try:
        winzip_aes._require_backend()
        return True
    except Exception:
        return False


class TestKeyDerivation(unittest.TestCase):
    def test_pbkdf2_layout(self):
        import hashlib
        import hmac

        salt = b"\x01\x02\x03\x04\x05\x06\x07\x08"
        password = b"correct horse battery staple"
        enc, auth, verify = winzip_aes.derive_keys(password, salt, 3)
        expected = hashlib.pbkdf2_hmac("sha1", password, salt, 1000, dklen=66)
        self.assertEqual(enc, expected[:32])
        self.assertEqual(auth, expected[32:64])
        self.assertEqual(verify, expected[64:66])
        self.assertEqual(len(verify), 2)

    def test_check_password_uses_verification_value(self):
        salt = os.urandom(16)
        password = b"hunter2"
        _, _, verify = winzip_aes.derive_keys(password, salt, 3)
        self.assertTrue(winzip_aes.check_password(password, salt, 3, verify))
        self.assertFalse(winzip_aes.check_password(b"hunter3", salt, 3, verify))

    def test_auth_code_is_ten_bytes(self):
        import hmac
        import hashlib

        key = os.urandom(32)
        data = b"some ciphertext"
        expected = hmac.new(key, data, hashlib.sha1).digest()[:10]
        self.assertEqual(winzip_aes.auth_code(key, data), expected)
        self.assertEqual(len(expected), 10)


class TestAesArchives(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="zipcrack-aes-")
        self.members = {"secret.txt": b"top secret payload" * 10, "note.txt": b"short"}
        self.password = "AesSecret42!"

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def _make(self, strength=3, variant="le32"):
        path = os.path.join(self.tmp, f"aes{strength}.zip")
        make_aes_zip(path, self.password, self.members, strength=strength, counter_variant=variant)
        return path

    def test_inspection_detects_aes(self):
        if not _aes_available():
            self.skipTest("cryptography is not installed")
        path = self._make()
        info = archive.inspect_archive(path)
        self.assertIsNone(info.error)
        self.assertEqual(info.encryption_summary, "WinZip AES-256")
        entry = info.encrypted_entries[0]
        self.assertTrue(entry.aes)
        self.assertEqual(entry.aes_strength, 3)
        self.assertEqual(len(entry.salt), 16)
        self.assertEqual(len(entry.verification), 2)

    def test_fast_check_and_verification(self):
        if not _aes_available():
            self.skipTest("cryptography is not installed")
        path = self._make()
        info = archive.inspect_archive(path)
        entry = info.encrypted_entries[0]
        self.assertTrue(archive.fast_check(path, entry, self.password.encode()))
        self.assertFalse(archive.fast_check(path, entry, b"wrong-password"))
        self.assertTrue(archive.verify_entry(path, entry, self.password.encode()))
        self.assertFalse(archive.verify_entry(path, entry, b"wrong-password"))

    def test_both_counter_conventions_are_detected(self):
        if not _aes_available():
            self.skipTest("cryptography is not installed")
        for variant in winzip_aes.CTR_VARIANTS:
            path = os.path.join(self.tmp, f"variant_{variant}.zip")
            make_aes_zip(path, self.password, self.members, counter_variant=variant)
            info = archive.inspect_archive(path)
            entry = info.encrypted_entries[0]
            self.assertTrue(
                archive.verify_entry(path, entry, self.password.encode()),
                f"counter variant {variant} was not recognised",
            )

    def test_aes_128_and_192(self):
        if not _aes_available():
            self.skipTest("cryptography is not installed")
        for strength, salt_len in ((1, 8), (2, 12)):
            path = os.path.join(self.tmp, f"aes{strength}.zip")
            make_aes_zip(path, self.password, self.members, strength=strength)
            info = archive.inspect_archive(path)
            entry = info.encrypted_entries[0]
            self.assertEqual(len(entry.salt), salt_len)
            self.assertTrue(archive.verify_entry(path, entry, self.password.encode()))

    def test_extract_aes_archive(self):
        if not _aes_available():
            self.skipTest("cryptography is not installed")
        path = self._make()
        data = archive.build_decrypted_zip(path, self.password.encode())
        import io
        import zipfile

        with zipfile.ZipFile(io.BytesIO(data)) as rebuilt:
            self.assertEqual(rebuilt.read("secret.txt"), self.members["secret.txt"])
            self.assertEqual(rebuilt.read("note.txt"), self.members["note.txt"])


if __name__ == "__main__":
    unittest.main()
