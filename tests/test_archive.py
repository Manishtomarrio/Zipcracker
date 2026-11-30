"""Tests for archive inspection, verification and extraction."""

import os
import subprocess
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zipcrack import archive
from tests.fixtures import make_encrypted_zip


class TestInspection(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="zipcrack-archive-")
        self.path = os.path.join(self.tmp, "sample.zip")
        self.members = {"a.txt": b"alpha content", "b.txt": b"beta content" * 20}
        self.password = "ArchivePass1"
        make_encrypted_zip(self.path, self.password, self.members)

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_detects_encrypted_entries(self):
        info = archive.inspect_archive(self.path)
        self.assertIsNone(info.error)
        self.assertTrue(info.has_encryption)
        self.assertEqual(len(info.encrypted_entries), 2)
        self.assertEqual(info.encryption_summary, "ZipCrypto")
        for entry in info.entries:
            self.assertTrue(entry.encrypted)
            self.assertEqual(entry.data_offset > 0, True)
            self.assertEqual(len(entry.header12), 12)

    def test_fast_check_accepts_only_the_right_password(self):
        info = archive.inspect_archive(self.path)
        entry = info.encrypted_entries[0]
        self.assertTrue(archive.fast_check(self.path, entry, self.password.encode()))
        self.assertFalse(archive.fast_check(self.path, entry, b"wrong-password"))

    def test_verify_entry(self):
        info = archive.inspect_archive(self.path)
        entry = info.encrypted_entries[0]
        self.assertTrue(archive.verify_entry(self.path, entry, self.password.encode()))
        self.assertFalse(archive.verify_entry(self.path, entry, b"wrong-password"))

    def test_verify_password_over_all_entries(self):
        info = archive.inspect_archive(self.path)
        self.assertTrue(archive.verify_password(self.path, info, self.password.encode()))
        self.assertFalse(archive.verify_password(self.path, info, b"nope"))

    def test_extract_and_rebuild(self):
        data = archive.build_decrypted_zip(self.path, self.password.encode())
        with zipfile.ZipFile(__import__("io").BytesIO(data)) as rebuilt:
            self.assertEqual(sorted(rebuilt.namelist()), ["a.txt", "b.txt"])
            self.assertEqual(rebuilt.read("a.txt"), self.members["a.txt"])
            self.assertEqual(rebuilt.read("b.txt"), self.members["b.txt"])
            # The rebuilt archive must not be encrypted any more.
            self.assertFalse(rebuilt.infolist()[0].flag_bits & 0x01)

    def test_unencrypted_archive_is_reported(self):
        plain = os.path.join(self.tmp, "plain.zip")
        with zipfile.ZipFile(plain, "w") as handle:
            handle.writestr("x.txt", "no password here")
        info = archive.inspect_archive(plain)
        self.assertIsNone(info.error)
        self.assertFalse(info.has_encryption)

    def test_broken_archive_reports_error(self):
        broken = os.path.join(self.tmp, "broken.zip")
        with open(broken, "wb") as handle:
            handle.write(b"PK\x03\x04 this is not a zip file")
        info = archive.inspect_archive(broken)
        self.assertIsNotNone(info.error)


class TestAgainstInfoZip(unittest.TestCase):
    """The tool must work with archives produced by Info-ZIP."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="zipcrack-infozip-")
        self.path = os.path.join(self.tmp, "sample.zip")
        self.password = "InfoZip2024!"
        self.content = b"the quick brown fox" * 50
        try:
            with open(os.path.join(self.tmp, "sample.txt"), "wb") as handle:
                handle.write(self.content)
            subprocess.run(
                ["zip", "-q", "-P", self.password, self.path, "sample.txt"],
                cwd=self.tmp,
                check=True,
            )
            self.available = True
        except (OSError, subprocess.CalledProcessError):
            self.available = False

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_inspect_and_crack_infozip_archive(self):
        if not self.available:
            self.skipTest("Info-ZIP 'zip' is not available")
        info = archive.inspect_archive(self.path)
        self.assertIsNone(info.error)
        self.assertEqual(info.encryption_summary, "ZipCrypto")
        entry = info.encrypted_entries[0]
        self.assertTrue(archive.fast_check(self.path, entry, self.password.encode()))
        self.assertFalse(archive.fast_check(self.path, entry, b"bad"))
        self.assertTrue(archive.verify_entry(self.path, entry, self.password.encode()))
        rebuilt = archive.build_decrypted_zip(self.path, self.password.encode())
        with zipfile.ZipFile(__import__("io").BytesIO(rebuilt)) as handle:
            self.assertEqual(handle.read("sample.txt"), self.content)


if __name__ == "__main__":
    unittest.main()
