"""Tests for report generation."""

import json
import unittest

from log_analyzer.detector import Alert
from log_analyzer.reporter import Reporter


class TestReporter(unittest.TestCase):
    def setUp(self):
        self.reporter = Reporter()
        self.stats = {
            "total_entries": 10,
            "entries_by_type": {"apache": 5, "auth": 5},
            "entries_by_severity": {"info": 7, "warning": 3},
            "top_source_ips": [{"ip": "10.0.0.50", "count": 8}],
            "hourly_distribution": {"08:00": 6, "09:00": 4},
            "http_status_distribution": {"2xx": 4, "4xx": 1},
            "error_rate": {
                "total_requests": 5,
                "error_count": 1,
                "error_rate_percent": 20.0,
            },
        }
        self.alerts = [
            Alert(
                alert_type="brute_force",
                severity="high",
                source_ip="10.0.0.50",
                description="Brute force detected: 6 attempts",
                evidence_count=6,
            ),
        ]

    def test_json_output_valid(self):
        output = self.reporter.generate(self.stats, self.alerts, fmt="json")
        data = json.loads(output)
        self.assertEqual(data["summary"]["total_alerts"], 1)
        self.assertEqual(data["summary"]["high"], 1)
        self.assertEqual(data["statistics"]["total_entries"], 10)
        self.assertEqual(len(data["alerts"]), 1)

    def test_text_output_contains_sections(self):
        output = self.reporter.generate(self.stats, self.alerts, fmt="text")
        self.assertIn("SECURITY LOG ANALYSIS REPORT", output)
        self.assertIn("ALERT SUMMARY", output)
        self.assertIn("STATISTICS", output)
        self.assertIn("ALERTS", output)
        self.assertIn("brute_force", output)
        self.assertIn("10.0.0.50", output)

    def test_empty_alerts(self):
        output = self.reporter.generate(self.stats, [], fmt="json")
        data = json.loads(output)
        self.assertEqual(data["summary"]["total_alerts"], 0)


if __name__ == "__main__":
    unittest.main()
