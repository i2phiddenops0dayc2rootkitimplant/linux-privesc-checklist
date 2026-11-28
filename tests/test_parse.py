"""Tests for the collector-output parser."""

import tempfile
import unittest
from pathlib import Path

import importlib.util

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "parse.py"
spec = importlib.util.spec_from_file_location("privesc_parse", SCRIPT)
parse = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(parse)


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.dir = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_sample_collect_produces_ranked_findings(self):
        source = Path(__file__).resolve().parents[1] / "examples" / "sample_collect"
        findings = parse.analyze(source)
        self.assertTrue(any("Passwordless sudo" in f["title"] for f in findings["high"]))
        self.assertTrue(any("Writable scheduled" in f["title"] for f in findings["high"]))
        self.assertTrue(any("PATH" in f["title"] for f in findings["medium"]))
        report = parse.format_report(findings, source)
        self.assertIn("Total findings:", report)

    def test_empty_directory_is_clean(self):
        findings = parse.analyze(self.dir)
        self.assertEqual(findings, {"high": [], "medium": [], "low": []})


if __name__ == "__main__":
    unittest.main()
