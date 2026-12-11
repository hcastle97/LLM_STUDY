"""Tests for CLI and integration."""

import unittest
from pathlib import Path

from log_analyzer.cli import detect_log_type, load_and_parse


SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


class TestDetectLogType(unittest.TestCase):
    def test_auth_log(self):
        self.assertEqual(detect_log_type("/var/log/auth.log"), "auth")

    def test_access_log(self):
        self.assertEqual(detect_log_type("/var/log/apache2/access.log"), "apache")

    def test_iptables_log(self):
        self.assertEqual(detect_log_type("iptables.log"), "iptables")

    def test_firewall_log(self):
        self.assertEqual(detect_log_type("firewall.log"), "iptables")

    def test_nginx_log(self):
        self.assertEqual(detect_log_type("nginx_access.log"), "nginx")

    def test_default_syslog(self):
        self.assertEqual(detect_log_type("messages"), "syslog")


class TestLoadAndParse(unittest.TestCase):
    def test_parse_sample_auth(self):
        entries = load_and_parse([str(SAMPLES_DIR / "auth.log")])
        self.assertGreater(len(entries), 0)
        self.assertTrue(all(e.log_type == "auth" for e in entries))

    def test_parse_sample_access(self):
        entries = load_and_parse([str(SAMPLES_DIR / "access.log")])
        self.assertGreater(len(entries), 0)
        self.assertTrue(all(e.log_type == "apache" for e in entries))

    def test_parse_sample_iptables(self):
        entries = load_and_parse([str(SAMPLES_DIR / "iptables.log")])
        self.assertGreater(len(entries), 0)

    def test_parse_sample_syslog(self):
        entries = load_and_parse([str(SAMPLES_DIR / "syslog.log")])
        self.assertGreater(len(entries), 0)

    def test_parse_multiple_files(self):
        files = [
            str(SAMPLES_DIR / "auth.log"),
            str(SAMPLES_DIR / "access.log"),
        ]
        entries = load_and_parse(files)
        types = {e.log_type for e in entries}
        self.assertIn("auth", types)
        self.assertIn("apache", types)

    def test_missing_file_skipped(self):
        entries = load_and_parse(["/nonexistent/file.log"])
        self.assertEqual(len(entries), 0)

    def test_explicit_type_override(self):
        entries = load_and_parse([str(SAMPLES_DIR / "access.log")], log_type="apache")
        self.assertTrue(all(e.log_type == "apache" for e in entries))


if __name__ == "__main__":
    unittest.main()
