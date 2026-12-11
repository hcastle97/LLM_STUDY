"""Tests for the statistics analyzer."""

import unittest
from datetime import datetime

from log_analyzer.models import LogEntry
from log_analyzer.stats import StatisticsAnalyzer


class TestStatisticsAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = StatisticsAnalyzer()
        self.entries = [
            LogEntry(
                timestamp=datetime(2024, 12, 10, 8, 0, 0),
                source_ip="192.168.1.1",
                message="GET / 200",
                raw="",
                log_type="apache",
                severity="info",
                extra={"method": "GET", "path": "/", "status": 200},
            ),
            LogEntry(
                timestamp=datetime(2024, 12, 10, 8, 30, 0),
                source_ip="10.0.0.50",
                message="GET /admin 403",
                raw="",
                log_type="apache",
                severity="error",
                extra={"method": "GET", "path": "/admin", "status": 403},
            ),
            LogEntry(
                timestamp=datetime(2024, 12, 10, 9, 0, 0),
                source_ip="10.0.0.50",
                message="Failed password for root",
                raw="",
                log_type="auth",
                severity="warning",
                extra={"auth_type": "failed", "user": "root"},
            ),
        ]

    def test_total_entries(self):
        result = self.analyzer.analyze(self.entries)
        self.assertEqual(result["total_entries"], 3)

    def test_entries_by_type(self):
        result = self.analyzer.analyze(self.entries)
        self.assertEqual(result["entries_by_type"]["apache"], 2)
        self.assertEqual(result["entries_by_type"]["auth"], 1)

    def test_top_source_ips(self):
        result = self.analyzer.analyze(self.entries)
        ips = {item["ip"]: item["count"] for item in result["top_source_ips"]}
        self.assertEqual(ips["10.0.0.50"], 2)
        self.assertEqual(ips["192.168.1.1"], 1)

    def test_hourly_distribution(self):
        result = self.analyzer.analyze(self.entries)
        self.assertEqual(result["hourly_distribution"]["08:00"], 2)
        self.assertEqual(result["hourly_distribution"]["09:00"], 1)

    def test_error_rate(self):
        result = self.analyzer.analyze(self.entries)
        err = result["error_rate"]
        self.assertEqual(err["total_requests"], 2)
        self.assertEqual(err["error_count"], 1)
        self.assertEqual(err["error_rate_percent"], 50.0)

    def test_http_status_distribution(self):
        result = self.analyzer.analyze(self.entries)
        self.assertEqual(result["http_status_distribution"]["2xx"], 1)
        self.assertEqual(result["http_status_distribution"]["4xx"], 1)

    def test_empty_entries(self):
        result = self.analyzer.analyze([])
        self.assertEqual(result["total_entries"], 0)
        self.assertEqual(result["error_rate"]["total_requests"], 0)


if __name__ == "__main__":
    unittest.main()
