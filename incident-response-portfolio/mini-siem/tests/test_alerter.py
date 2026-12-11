"""Tests for the alerter."""

import json
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from siem.alerter import Alerter
from siem.models import Alert, Severity
from siem.store import EventStore


class TestAlerter(unittest.TestCase):
    def setUp(self):
        self.tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp_db.close()
        self.store = EventStore(self.tmp_db.name)
        self.tmp_log = tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False, mode="w")
        self.tmp_log.close()

    def tearDown(self):
        self.store.close()
        Path(self.tmp_db.name).unlink(missing_ok=True)
        Path(self.tmp_log.name).unlink(missing_ok=True)

    def _make_alert(self, rule_name="Test Rule", severity=Severity.HIGH):
        return Alert(
            rule_name=rule_name,
            severity=severity,
            description="Test alert description",
            matched_events=["evt1", "evt2", "evt3"],
            timestamp=datetime(2026, 12, 10, 14, 30, 0),
        )

    def test_process_alert_stores_in_db(self):
        alerter = Alerter(self.store)
        alert = self._make_alert()
        alerter.process_alert(alert)
        self.assertEqual(self.store.get_alert_count(), 1)

    def test_process_alert_writes_to_file(self):
        alerter = Alerter(self.store, alert_log_path=Path(self.tmp_log.name))
        alert = self._make_alert()
        alerter.process_alert(alert)

        with open(self.tmp_log.name) as f:
            line = f.readline()
        data = json.loads(line)
        self.assertEqual(data["rule_name"], "Test Rule")

    def test_summary(self):
        alerter = Alerter(self.store)
        alerter.process_alert(self._make_alert(severity=Severity.HIGH))
        alerter.process_alert(self._make_alert(severity=Severity.CRITICAL))
        alerter.process_alert(self._make_alert(rule_name="Other Rule", severity=Severity.HIGH))

        summary = alerter.get_summary()
        self.assertEqual(summary["total_alerts"], 3)
        self.assertEqual(summary["by_severity"]["high"], 2)
        self.assertEqual(summary["by_severity"]["critical"], 1)


if __name__ == "__main__":
    unittest.main()
