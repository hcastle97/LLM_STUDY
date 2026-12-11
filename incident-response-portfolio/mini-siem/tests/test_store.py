"""Tests for the event store."""

import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from siem.models import Alert, EventType, NormalizedEvent, Severity
from siem.store import EventStore


class TestEventStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()
        self.store = EventStore(self.tmp.name)

    def tearDown(self):
        self.store.close()
        Path(self.tmp.name).unlink(missing_ok=True)

    def _make_event(self, **kwargs):
        defaults = {
            "timestamp": datetime(2026, 12, 10, 14, 0, 0),
            "event_type": EventType.AUTH_FAILURE,
            "source_ip": "192.168.1.100",
            "username": "admin",
            "message": "Failed password",
        }
        defaults.update(kwargs)
        return NormalizedEvent(**defaults)

    def test_insert_and_query_event(self):
        event = self._make_event()
        self.store.insert_event(event)
        self.assertEqual(self.store.get_event_count(), 1)

        results = self.store.query_events(event_type="auth_failure")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.100")

    def test_insert_events_batch(self):
        events = [self._make_event() for _ in range(10)]
        self.store.insert_events(events)
        self.assertEqual(self.store.get_event_count(), 10)

    def test_query_by_source_ip(self):
        self.store.insert_event(self._make_event(source_ip="10.0.0.1"))
        self.store.insert_event(self._make_event(source_ip="10.0.0.2"))

        results = self.store.query_events(source_ip="10.0.0.1")
        self.assertEqual(len(results), 1)

    def test_query_by_username(self):
        self.store.insert_event(self._make_event(username="alice"))
        self.store.insert_event(self._make_event(username="bob"))

        results = self.store.query_events(username="alice")
        self.assertEqual(len(results), 1)

    def test_insert_and_query_alert(self):
        alert = Alert(
            rule_name="test_rule",
            severity=Severity.HIGH,
            description="Test alert",
            matched_events=["evt1", "evt2"],
            metadata={"key": "value"},
        )
        self.store.insert_alert(alert)
        self.assertEqual(self.store.get_alert_count(), 1)

        results = self.store.query_alerts(severity="high")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["rule_name"], "test_rule")
        self.assertEqual(results[0]["matched_events"], ["evt1", "evt2"])

    def test_events_in_window(self):
        for i in range(5):
            self.store.insert_event(
                self._make_event(
                    timestamp=datetime(2026, 12, 10, 14, 0, i),
                    source_ip="192.168.1.100",
                )
            )
        results = self.store.get_events_in_window(
            event_type="auth_failure",
            field_name="source_ip",
            field_value="192.168.1.100",
            start_time=datetime(2026, 12, 10, 13, 0, 0),
            end_time=datetime(2026, 12, 10, 15, 0, 0),
        )
        self.assertEqual(len(results), 5)

    def test_invalid_field_raises(self):
        with self.assertRaises(ValueError):
            self.store.get_events_in_window(
                event_type="auth_failure",
                field_name="DROP TABLE events; --",
                field_value="x",
                start_time=datetime(2026, 12, 10, 13, 0, 0),
                end_time=datetime(2026, 12, 10, 15, 0, 0),
            )


if __name__ == "__main__":
    unittest.main()
