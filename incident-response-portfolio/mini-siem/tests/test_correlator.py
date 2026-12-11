"""Tests for the correlation engine."""

import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from siem.correlator import CorrelationEngine
from siem.models import EventType, NormalizedEvent, Severity
from siem.rules import DetectionRule
from siem.store import EventStore


class TestCorrelationEngine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()
        self.store = EventStore(self.tmp.name)
        self.brute_force_rule = DetectionRule(
            name="Brute Force",
            description="Multiple failed logins",
            severity=Severity.HIGH,
            event_type="auth_failure",
            group_by="source_ip",
            threshold=5,
            window_seconds=300,
        )

    def tearDown(self):
        self.store.close()
        Path(self.tmp.name).unlink(missing_ok=True)

    def _make_events(self, count, source_ip, base_time=None):
        if base_time is None:
            base_time = datetime(2026, 12, 10, 14, 0, 0)
        return [
            NormalizedEvent(
                timestamp=base_time + timedelta(seconds=i * 2),
                event_type=EventType.AUTH_FAILURE,
                source_ip=source_ip,
                username="admin",
                message=f"Failed password attempt {i}",
            )
            for i in range(count)
        ]

    def test_brute_force_triggers(self):
        events = self._make_events(7, "192.168.1.100")
        engine = CorrelationEngine(self.store, [self.brute_force_rule])
        alerts = engine.ingest_and_correlate(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_name, "Brute Force")
        self.assertEqual(alerts[0].severity, Severity.HIGH)
        self.assertGreaterEqual(len(alerts[0].matched_events), 5)

    def test_below_threshold_no_alert(self):
        events = self._make_events(3, "192.168.1.100")
        engine = CorrelationEngine(self.store, [self.brute_force_rule])
        alerts = engine.ingest_and_correlate(events)
        self.assertEqual(len(alerts), 0)

    def test_outside_window_no_alert(self):
        base = datetime(2026, 12, 10, 14, 0, 0)
        events = [
            NormalizedEvent(
                timestamp=base + timedelta(minutes=i * 10),
                event_type=EventType.AUTH_FAILURE,
                source_ip="192.168.1.100",
                username="admin",
                message=f"attempt {i}",
            )
            for i in range(7)
        ]
        engine = CorrelationEngine(self.store, [self.brute_force_rule])
        alerts = engine.ingest_and_correlate(events)
        self.assertEqual(len(alerts), 0)

    def test_multiple_ips_separate_alerts(self):
        events = self._make_events(6, "10.0.0.1") + self._make_events(6, "10.0.0.2")
        engine = CorrelationEngine(self.store, [self.brute_force_rule])
        alerts = engine.ingest_and_correlate(events)
        self.assertEqual(len(alerts), 2)

    def test_disabled_rule_skipped(self):
        disabled_rule = DetectionRule(
            name="Disabled",
            description="Should not fire",
            severity=Severity.LOW,
            event_type="auth_failure",
            group_by="source_ip",
            threshold=1,
            window_seconds=600,
            enabled=False,
        )
        events = self._make_events(5, "10.0.0.1")
        engine = CorrelationEngine(self.store, [disabled_rule])
        alerts = engine.ingest_and_correlate(events)
        self.assertEqual(len(alerts), 0)

    def test_deduplication(self):
        events = self._make_events(7, "192.168.1.100")
        engine = CorrelationEngine(self.store, [self.brute_force_rule])
        alerts1 = engine.ingest_and_correlate(events)
        alerts2 = engine.run_all_rules()
        self.assertEqual(len(alerts1), 1)
        self.assertEqual(len(alerts2), 0)


if __name__ == "__main__":
    unittest.main()
