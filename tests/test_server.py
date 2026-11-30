"""Tests for the HTTP layer: multipart parsing, routing and static files."""

import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zipcrack.server import Router, error_response, json_response, parse_multipart


class TestMultipart(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="zipcrack-multipart-")

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def _body(self, boundary, parts):
        chunks = []
        for name, value, filename in parts:
            head = f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\""
            if filename:
                head += f"; filename=\"{filename}\""
            head += "\r\n\r\n"
            chunks.append(head.encode())
            chunks.append(value if isinstance(value, bytes) else value.encode())
            chunks.append(b"\r\n")
        chunks.append(f"--{boundary}--\r\n".encode())
        return b"".join(chunks)

    def test_fields_and_files(self):
        boundary = "----test1234"
        body = self._body(
            boundary,
            [
                ("source", "upload", None),
                ("archive", b"\x00\x01binary\xffdata", "target.zip"),
            ],
        )
        form, files = parse_multipart(io.BytesIO(body), boundary, self.tmp, 1 << 20, len(body))
        self.assertEqual(form["source"], "upload")
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].field, "archive")
        self.assertEqual(files[0].filename, "target.zip")
        self.assertEqual(files[0].size, len(b"\x00\x01binary\xffdata"))
        with open(files[0].path, "rb") as handle:
            self.assertEqual(handle.read(), b"\x00\x01binary\xffdata")

    def test_boundary_that_already_starts_with_hyphens(self):
        """curl style boundaries contain the ``--`` prefix themselves."""
        boundary = "------------------------0e0e1c2b"
        body = self._body(boundary, [("a", "1", None), ("b", "2", None)])
        form, files = parse_multipart(io.BytesIO(body), boundary, self.tmp, 1 << 20, len(body))
        self.assertEqual(form["a"], "1")
        self.assertEqual(form["b"], "2")
        self.assertEqual(files, [])

    def test_large_file_is_streamed_to_disk(self):
        boundary = "----big"
        payload = os.urandom(400000)
        body = self._body(boundary, [("f", payload, "big.bin")])
        form, files = parse_multipart(io.BytesIO(body), boundary, self.tmp, 1 << 20, len(body))
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].size, len(payload))
        with open(files[0].path, "rb") as handle:
            self.assertEqual(handle.read(), payload)

    def test_content_length_stops_the_read(self):
        """A truncated body must not block the server."""
        boundary = "----trunc"
        body = self._body(boundary, [("a", "value", None)])
        # Announce fewer bytes than the body actually contains.
        form, files = parse_multipart(io.BytesIO(body), boundary, self.tmp, 1 << 20, 10)
        self.assertEqual(files, [])

    def test_empty_body(self):
        form, files = parse_multipart(io.BytesIO(b""), "----x", self.tmp, 1 << 20, 0)
        self.assertEqual(form, {})
        self.assertEqual(files, [])


class TestRouter(unittest.TestCase):
    def test_pattern_matching(self):
        router = Router()

        @router.get("/api/scans/<job_id>")
        def handler(request):
            return json_response({"id": request.params["job_id"]})

        found, params = router.resolve("GET", "/api/scans/abc123")
        self.assertIsNotNone(found)
        self.assertEqual(params["job_id"], "abc123")

        missing, _ = router.resolve("GET", "/api/unknown")
        self.assertIsNone(missing)

    def test_method_not_allowed(self):
        router = Router()
        router.add("POST", "/api/x", lambda request: json_response({}))
        with self.assertRaises(Exception) as ctx:
            router.resolve("GET", "/api/x")
        self.assertEqual(ctx.exception.allowed, ["POST"])


class TestResponses(unittest.TestCase):
    def test_json_response(self):
        response = json_response({"hello": "world"})
        self.assertEqual(response.status, 200)
        self.assertIn(b"hello", response.body)
        self.assertIn("application/json", response.content_type)

    def test_error_response(self):
        response = error_response("nope", status=422)
        self.assertEqual(response.status, 422)
        self.assertIn(b"nope", response.body)


if __name__ == "__main__":
    unittest.main()
