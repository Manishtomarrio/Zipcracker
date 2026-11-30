"""Tests for the scanning engine and the candidate sources."""

import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zipcrack.engine import JobManager, STATUS_EXHAUSTED, STATUS_FOUND, STATUS_STOPPED
from zipcrack.wordlists import CandidateSource
from tests.fixtures import make_encrypted_zip, write_wordlist


class TestCandidateSource(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="zipcrack-source-")
        self.words = [f"candidate{i:04d}" for i in range(500)]
        self.path = write_wordlist(os.path.join(self.tmp, "words.txt"), self.words)

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_iter_candidates(self):
        source = CandidateSource(wordlist_path=self.path)
        self.assertEqual(list(source.iter_candidates()), self.words)

    def test_parallel_split_covers_every_line_exactly_once(self):
        """Splitting a word list across workers must not lose or duplicate lines."""
        for parts in (1, 2, 3, 5, 8):
            collected = []
            for part in range(parts):
                source = CandidateSource(wordlist_path=self.path)
                collected.extend(source.iter_part(part, parts))
            self.assertEqual(len(collected), len(self.words), f"parts={parts}")
            self.assertEqual(sorted(collected), sorted(self.words), f"parts={parts}")

    def test_case_variants(self):
        source = CandidateSource(wordlist_path=self.path, variants="case")
        candidates = list(source.iter_candidates())
        self.assertIn("candidate0000", candidates)
        self.assertIn("CANDIDATE0000", candidates)
        self.assertIn("Candidate0000", candidates)

    def test_suffix_variants(self):
        source = CandidateSource(wordlist_path=self.path, variants="case+suffix")
        candidates = list(source.iter_candidates())
        self.assertIn("candidate0000123", candidates)
        self.assertIn("candidate0000!", candidates)

    def test_numeric_range(self):
        source = CandidateSource(numeric_range=(7, 12), numeric_width=4)
        self.assertEqual(list(source.iter_candidates()), ["0007", "0008", "0009", "0010", "0011", "0012"])

    def test_numeric_range_split(self):
        source = CandidateSource(numeric_range=(0, 999), numeric_width=4)
        collected = []
        for part in range(4):
            collected.extend(source.iter_part(part, 4))
        self.assertEqual(len(collected), 1000)
        self.assertEqual(len(set(collected)), 1000)

    def test_estimated_total(self):
        source = CandidateSource(wordlist_path=self.path)
        self.assertEqual(source.estimated_total(), 500)
        source = CandidateSource(wordlist_path=self.path, variants="case")
        self.assertEqual(source.estimated_total(), 2000)


class TestEngine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="zipcrack-engine-")
        self.zip_path = os.path.join(self.tmp, "target.zip")
        self.password = "EnginePass123"
        make_encrypted_zip(self.zip_path, self.password, {"data.txt": b"payload" * 50})
        self.manager = JobManager()

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def _wordlist(self, name, words):
        return write_wordlist(os.path.join(self.tmp, name), words)

    def test_finds_password_in_wordlist(self):
        words = [f"wrong{i}" for i in range(50)] + [self.password] + ["another"]
        source = CandidateSource(wordlist_path=self._wordlist("a.txt", words))
        job = self.manager.create(self.zip_path, source, workers=2)
        self.assertTrue(job.wait(30))
        status = job.to_dict()
        self.assertEqual(status["status"], STATUS_FOUND)
        self.assertEqual(status["found_password"], self.password)
        self.assertTrue(status["verified"])
        self.assertLessEqual(status["attempts"], len(words))

    def test_finds_password_with_parallel_workers(self):
        words = [f"wrong{i}" for i in range(500)] + [self.password]
        source = CandidateSource(wordlist_path=self._wordlist("b.txt", words))
        job = self.manager.create(self.zip_path, source, workers=4)
        self.assertTrue(job.wait(30))
        self.assertEqual(job.to_dict()["found_password"], self.password)

    def test_reports_exhausted_when_not_found(self):
        words = [f"wrong{i}" for i in range(100)]
        source = CandidateSource(wordlist_path=self._wordlist("c.txt", words))
        job = self.manager.create(self.zip_path, source, workers=2)
        self.assertTrue(job.wait(30))
        status = job.to_dict()
        self.assertEqual(status["status"], STATUS_EXHAUSTED)
        self.assertIsNone(status["found_password"])
        self.assertEqual(status["attempts"], 100)

    def test_numeric_range_scan(self):
        source = CandidateSource(numeric_range=(9990, 10010), numeric_width=4)
        job = self.manager.create(self.zip_path, source, workers=2)
        self.assertTrue(job.wait(30))
        # The password is not numeric, so the scan must simply exhaust.
        self.assertEqual(job.to_dict()["status"], STATUS_EXHAUSTED)

    def test_case_variants_find_the_password(self):
        """A lower case base word must reach the capitalised password."""
        path = os.path.join(self.tmp, "case.zip")
        make_encrypted_zip(path, "Enginepass123", {"data.txt": b"payload"})
        # "enginepass123" -> capitalised -> "Enginepass123"
        words = ["enginepass123"]
        source = CandidateSource(wordlist_path=self._wordlist("d.txt", words), variants="case")
        job = self.manager.create(path, source, workers=1)
        self.assertTrue(job.wait(30))
        self.assertEqual(job.to_dict()["found_password"], "Enginepass123")

    def test_stop_ends_the_scan(self):
        words = [f"wrong{i}" for i in range(200000)]
        source = CandidateSource(wordlist_path=self._wordlist("e.txt", words))
        job = self.manager.create(self.zip_path, source, workers=2)
        time.sleep(0.4)
        job.stop()
        self.assertTrue(job.wait(15))
        self.assertIn(job.to_dict()["status"], (STATUS_STOPPED, STATUS_EXHAUSTED))

    def test_unencrypted_archive_reports_error(self):
        import zipfile

        plain = os.path.join(self.tmp, "plain.zip")
        with zipfile.ZipFile(plain, "w") as handle:
            handle.writestr("x.txt", "no password")
        source = CandidateSource(wordlist_path=self._wordlist("f.txt", ["a"]))
        job = self.manager.create(plain, source, workers=1)
        self.assertTrue(job.wait(10))
        self.assertEqual(job.to_dict()["status"], "error")

    def test_progress_is_reported(self):
        words = [f"wrong{i}" for i in range(200)]
        source = CandidateSource(wordlist_path=self._wordlist("g.txt", words))
        job = self.manager.create(self.zip_path, source, workers=1)
        job.wait(30)
        status = job.to_dict()
        self.assertGreaterEqual(status["progress"], 100.0)
        self.assertGreater(status["rate"], 0)


if __name__ == "__main__":
    unittest.main()
