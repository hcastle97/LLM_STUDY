"""Tests for rule loading."""

import tempfile
import unittest
from pathlib import Path

from siem.models import Severity
from siem.rules import load_rule, load_rules_from_file


class TestRuleLoading(unittest.TestCase):
    def test_load_single_rule(self):
        data = {
            "title": "Test Rule",
            "description": "A test rule",
            "level": "high",
            "enabled": True,
            "tags": ["test"],
            "detection": {
                "event_type": "auth_failure",
                "group_by": "source_ip",
                "threshold": 5,
                "window_seconds": 300,
            },
        }
        rule = load_rule(data)
        self.assertEqual(rule.name, "Test Rule")
        self.assertEqual(rule.severity, Severity.HIGH)
        self.assertEqual(rule.event_type, "auth_failure")
        self.assertEqual(rule.group_by, "source_ip")
        self.assertEqual(rule.threshold, 5)
        self.assertEqual(rule.window_seconds, 300)
        self.assertTrue(rule.enabled)

    def test_load_rule_defaults(self):
        data = {
            "title": "Minimal Rule",
            "detection": {},
        }
        rule = load_rule(data)
        self.assertEqual(rule.severity, Severity.MEDIUM)
        self.assertEqual(rule.threshold, 5)
        self.assertEqual(rule.window_seconds, 300)
        self.assertTrue(rule.enabled)

    def test_load_rules_from_yaml_file(self):
        from pathlib import Path
        rules_dir = Path(__file__).parent.parent / "rules"
        brute_force = rules_dir / "brute_force.yml"
        if not brute_force.exists():
            self.skipTest("Rule file not found")
        rules = load_rules_from_file(brute_force)
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0].name, "Brute Force Login Attempt")
        self.assertEqual(rules[0].severity, Severity.HIGH)

    def test_load_rules_from_directory(self):
        from siem.rules import load_rules_from_directory
        rules_dir = Path(__file__).parent.parent / "rules"
        if not rules_dir.exists():
            self.skipTest("Rules directory not found")
        rules = load_rules_from_directory(rules_dir)
        self.assertGreaterEqual(len(rules), 4)


if __name__ == "__main__":
    unittest.main()
