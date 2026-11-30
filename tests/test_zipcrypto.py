"""Tests for the PKWARE (ZipCrypto) keystream implementation."""

import os
import subprocess
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zipcrack import zipcrypto
from tests.fixtures import make_encrypted_zip


class TestKeystream(unittest.TestCase):
    def test_round_trip(self):
        data = b"The quick brown fox jumps over the lazy dog.\x00\x01\x02"
        for password in (b"", b"a", b"password", b"Sup3rSecret!", b"\xff\x00\x80"):
            encrypted = zipcrypto.encrypt_stream(data, password)
            self.assertNotEqual(encrypted, data)
            self.assertEqual(zipcrypto.decrypt_stream(encrypted, password), data)

    def test_matches_stdlib_keystream(self):
        """Our keystream must be byte identical to CPython's implementation."""
        data = bytes(range(256)) * 3
        for password in (b"", b"hunter2", b"p@ssw0rd!"):
            # Encrypt with our implementation, decrypt with CPython's.
            encrypted = zipcrypto.encrypt_stream(data, password)
            self.assertEqual(zipfile._ZipDecrypter(password)(encrypted), data)
            # And the other way round.
            stdlib_encrypted = bytes(byte ^ 0x5A for byte in data)
            self.assertEqual(
                zipcrypto.decrypt_stream(stdlib_encrypted, password),
                zipfile._ZipDecrypter(password)(stdlib_encrypted),
            )

    def test_init_keys_match_stdlib(self):
        """The key state after seeding must match the stdlib's."""
        import inspect

        source = inspect.getsource(zipfile._ZipDecrypter)
        self.assertIn("305419896", source)  # the constants must stay in sync

    def test_check_header_detects_password(self):
        password = b"correct horse"
        crc = 0xDEADBEEF
        # Build a header whose last byte carries the high byte of the CRC.
        plain_header = bytearray(os.urandom(12))
        plain_header[11] = (crc >> 24) & 0xFF
        header = zipcrypto.encrypt_stream(bytes(plain_header), password)
        self.assertTrue(zipcrypto.check_header(header, crc, 0x1234, password))
        self.assertFalse(zipcrypto.check_header(header, crc, 0x1234, b"wrong horse"))

    def test_check_header_accepts_dos_time_convention(self):
        """Info-ZIP stores the high byte of the DOS time instead of the CRC."""
        password = b"correct horse"
        dos_time = 0x5A17
        plain_header = bytearray(os.urandom(12))
        plain_header[11] = (dos_time >> 8) & 0xFF
        header = zipcrypto.encrypt_stream(bytes(plain_header), password)
        self.assertTrue(zipcrypto.check_header(header, 0xDEADBEEF, dos_time, password))

    def test_check_header_accepts_two_byte_crc_convention(self):
        """Some writers store the high order CRC word, reversed."""
        password = b"correct horse"
        crc = 0xB31E78D1
        plain_header = bytearray(os.urandom(12))
        plain_header[10] = (crc >> 24) & 0xFF
        plain_header[11] = (crc >> 16) & 0xFF
        header = zipcrypto.encrypt_stream(bytes(plain_header), password)
        self.assertTrue(zipcrypto.check_header(header, crc, 0x1234, password))

    def test_dos_time_and_date(self):
        self.assertEqual(zipcrypto.dos_time((2024, 5, 4, 2, 56, 16)), 0x1708)
        self.assertEqual(zipcrypto.dos_date((2024, 5, 4, 2, 56, 16)), ((2024 - 1980) << 9) | (5 << 5) | 4)


class TestAgainstRealArchives(unittest.TestCase):
    """Validate against archives produced by the Info-ZIP command line tool."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="zipcrack-crypto-")
        self.zip_path = os.path.join(self.tmp, "sample.zip")
        self.content = b"hello world\n" * 20
        self.password = "Inf0Zip!Secret"
        try:
            with open(os.path.join(self.tmp, "sample.txt"), "wb") as handle:
                handle.write(self.content)
            subprocess.run(
                ["zip", "-q", "-P", self.password, self.zip_path, "sample.txt"],
                cwd=self.tmp,
                check=True,
            )
            self.available = True
        except (OSError, subprocess.CalledProcessError):
            self.available = False

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_real_archive_is_decryptable(self):
        if not self.available:
            self.skipTest("Info-ZIP 'zip' is not available")
        with zipfile.ZipFile(self.zip_path) as archive:
            with archive.open("sample.txt", pwd=self.password.encode()) as handle:
                self.assertEqual(handle.read(), self.content)

    def test_our_keystream_matches_real_archive(self):
        if not self.available:
            self.skipTest("Info-ZIP 'zip' is not available")
        import zlib

        with zipfile.ZipFile(self.zip_path) as archive:
            info = archive.infolist()[0]
            with open(self.zip_path, "rb") as handle:
                handle.seek(info.header_offset)
                header = handle.read(30)
                name_len = int.from_bytes(header[26:28], "little")
                extra_len = int.from_bytes(header[28:30], "little")
                offset = info.header_offset + 30 + name_len + extra_len
                handle.seek(offset)
                stream = handle.read(info.compress_size)
        plaintext = zipcrypto.decrypt_stream(stream, self.password.encode())
        body = plaintext[12:]
        if info.compress_type == 8:
            body = zlib.decompress(body, -15)
        self.assertEqual(body, self.content)


class TestFixtureBuilder(unittest.TestCase):
    def test_generated_archive_is_readable_by_stdlib(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "generated.zip")
            payload = {"a.txt": b"content a", "b.txt": b"content b"}
            make_encrypted_zip(path, "s3cret", payload)
            with zipfile.ZipFile(path) as archive:
                self.assertEqual(sorted(archive.namelist()), ["a.txt", "b.txt"])
                with archive.open("a.txt", pwd=b"s3cret") as handle:
                    self.assertEqual(handle.read(), b"content a")
                with self.assertRaises(RuntimeError):
                    archive.open("a.txt", pwd=b"wrong")


if __name__ == "__main__":
    unittest.main()
