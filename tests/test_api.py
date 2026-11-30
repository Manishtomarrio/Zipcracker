"""End to end tests for the HTTP API."""

import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zipcrack.api import Api, build_router
from zipcrack.server import ZipCrackHTTPServer, make_handler
from tests.fixtures import make_encrypted_zip, write_wordlist


def build_multipart(fields: dict, files: dict) -> tuple[bytes, str]:
    """Build a multipart/form-data body.

    ``fields`` maps names to text values, ``files`` maps names to
    (filename, content) tuples.
    """
    boundary = "----zipcrack" + uuid.uuid4().hex
    parts = []
    for name, value in fields.items():
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
            f"{value}\r\n".encode()
        )
    for name, (filename, content) in files.items():
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n".encode()
            + content
            + b"\r\n"
        )
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


class TestApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="zipcrack-api-")
        cls.static_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web")
        cls.api = Api(data_dir=cls.tmp, upload_dir=os.path.join(cls.tmp, "uploads"))
        router = build_router(cls.api)
        handler = make_handler(router, cls.static_dir, os.path.join(cls.tmp, "uploads"))
        cls.server = ZipCrackHTTPServer(("127.0.0.1", 0), handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # ------------------------------------------------------------------ helpers
    def get(self, path):
        with urllib.request.urlopen(self.base + path, timeout=30) as response:
            return response.status, json.loads(response.read().decode())

    def post_multipart(self, path, fields, files):
        body, content_type = build_multipart(fields, files)
        request = urllib.request.Request(
            self.base + path,
            data=body,
            headers={"Content-Type": content_type},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, json.loads(response.read().decode())

    def make_target(self, password="ApiPassword1"):
        path = os.path.join(self.tmp, f"target_{uuid.uuid4().hex[:6]}.zip")
        make_encrypted_zip(path, password, {"data.txt": b"api payload" * 10})
        return path, password

    # ------------------------------------------------------------------ tests
    def test_health(self):
        status, payload = self.get("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(payload["status"], "ok")
        self.assertIn("cpu_count", payload["capabilities"])

    def test_wordlists(self):
        status, payload = self.get("/api/wordlists")
        self.assertEqual(status, 200)
        ids = [item["id"] for item in payload["wordlists"]]
        self.assertIn("common", ids)

    def test_index_page_is_served(self):
        with urllib.request.urlopen(self.base + "/", timeout=30) as response:
            body = response.read().decode()
        self.assertEqual(response.status, 200)
        self.assertIn("ZipCrack", body)
        self.assertIn("app.js", body)

    def test_unknown_route(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(self.base + "/api/nope", timeout=30)
        self.assertEqual(ctx.exception.code, 404)

    def test_create_scan_and_recover_password(self):
        zip_path, password = self.make_target()
        wordlist = write_wordlist(
            os.path.join(self.tmp, f"wl_{uuid.uuid4().hex[:6]}.txt"),
            ["wrong", "another", password, "last"],
        )
        with open(zip_path, "rb") as handle:
            archive_bytes = handle.read()
        with open(wordlist, "rb") as handle:
            words_bytes = handle.read()

        status, payload = self.post_multipart(
            "/api/scans",
            {"source": "upload", "workers": "2", "variants": "none"},
            {"archive": ("target.zip", archive_bytes), "wordlist": ("words.txt", words_bytes)},
        )
        self.assertEqual(status, 201)
        job_id = payload["id"]
        self.assertEqual(payload["total"], 4)

        deadline = time.time() + 30
        final = payload
        while time.time() < deadline:
            _, final = self.get(f"/api/scans/{job_id}")
            if final["status"] in ("found", "exhausted", "error", "stopped"):
                break
            time.sleep(0.1)

        self.assertEqual(final["status"], "found")
        self.assertEqual(final["found_password"], password)
        self.assertTrue(final["verified"])

        # The entry listing must be available.
        _, entries = self.get(f"/api/scans/{job_id}/entries")
        self.assertEqual(entries["entries"][0]["name"], "data.txt")
        self.assertTrue(entries["entries"][0]["encrypted"])

        # And the decrypted archive must be downloadable.
        with urllib.request.urlopen(self.base + f"/api/scans/{job_id}/download", timeout=30) as response:
            data = response.read()
        self.assertEqual(response.status, 200)
        import zipfile

        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertEqual(archive.read("data.txt"), b"api payload" * 10)
            self.assertFalse(archive.infolist()[0].flag_bits & 0x01)

    def test_scan_with_builtin_wordlist(self):
        zip_path, _ = self.make_target(password="password")
        with open(zip_path, "rb") as handle:
            archive_bytes = handle.read()
        status, payload = self.post_multipart(
            "/api/scans",
            {"source": "builtin", "builtin": "common", "workers": "2"},
            {"archive": ("target.zip", archive_bytes)},
        )
        self.assertEqual(status, 201)
        job_id = payload["id"]
        deadline = time.time() + 60
        final = payload
        while time.time() < deadline:
            _, final = self.get(f"/api/scans/{job_id}")
            if final["status"] in ("found", "exhausted", "error", "stopped"):
                break
            time.sleep(0.2)
        self.assertEqual(final["status"], "found")
        self.assertEqual(final["found_password"], "password")

    def test_numeric_scan(self):
        zip_path, _ = self.make_target(password="0042")
        with open(zip_path, "rb") as handle:
            archive_bytes = handle.read()
        status, payload = self.post_multipart(
            "/api/scans",
            {"source": "numeric", "numeric_start": "0", "numeric_end": "2000", "workers": "2"},
            {"archive": ("target.zip", archive_bytes)},
        )
        self.assertEqual(status, 201)
        job_id = payload["id"]
        deadline = time.time() + 60
        final = payload
        while time.time() < deadline:
            _, final = self.get(f"/api/scans/{job_id}")
            if final["status"] in ("found", "exhausted", "error", "stopped"):
                break
            time.sleep(0.2)
        self.assertEqual(final["status"], "found")
        self.assertEqual(final["found_password"], "0042")

    def test_missing_archive_is_rejected(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.post_multipart("/api/scans", {"source": "builtin"}, {})
        self.assertEqual(ctx.exception.code, 400)
        self.assertIn("error", json.loads(ctx.exception.read().decode()))

    def test_scan_list(self):
        _, payload = self.get("/api/scans")
        self.assertIn("scans", payload)
        self.assertIsInstance(payload["scans"], list)

    def test_unknown_scan_id(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(self.base + "/api/scans/deadbeef", timeout=30)
        self.assertEqual(ctx.exception.code, 404)

    def test_download_before_crack_is_rejected(self):
        zip_path, _ = self.make_target()
        with open(zip_path, "rb") as handle:
            archive_bytes = handle.read()
        _, payload = self.post_multipart(
            "/api/scans",
            {"source": "builtin", "builtin": "common"},
            {"archive": ("target.zip", archive_bytes)},
        )
        job_id = payload["id"]
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(self.base + f"/api/scans/{job_id}/download", timeout=30)
        self.assertIn(ctx.exception.code, (404, 409))


if __name__ == "__main__":
    unittest.main()
