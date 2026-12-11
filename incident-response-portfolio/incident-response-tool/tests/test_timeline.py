import unittest
import tempfile
import os
from ir_tool.models import IncidentManager
from ir_tool.timeline import TimelineManager


class TestTimeline(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.mgr = IncidentManager(self.db_path)
        self.tm = TimelineManager(self.mgr.conn)

    def tearDown(self):
        self.mgr.close()
        os.close(self.db_fd)
        os.unlink(self.db_path)

    def test_add_and_get_events(self):
        inc_id = self.mgr.create_incident(title="Test", severity="high", category="malware")
        self.tm.add_event(inc_id, "analysis", "Analyzed malware sample", actor="analyst")
        self.tm.add_event(inc_id, "containment", "Host isolated", actor="admin")

        events = self.tm.get_timeline(inc_id)
        # 1 from creation + 2 added
        self.assertEqual(len(events), 3)
        self.assertEqual(events[1]["event_type"], "analysis")
        self.assertEqual(events[2]["actor"], "admin")

    def test_timeline_summary(self):
        inc_id = self.mgr.create_incident(title="Test", severity="low", category="phishing")
        self.tm.add_event(inc_id, "note", "Test note")
        summary = self.tm.get_timeline_summary(inc_id)
        self.assertIn("Test note", summary)
        self.assertIn("note", summary)

    def test_empty_timeline(self):
        inc_id = self.mgr.create_incident(title="Test", severity="low", category="test")
        events = self.tm.get_timeline(inc_id)
        # Should have at least the creation event
        self.assertGreaterEqual(len(events), 1)

    def test_event_ordering(self):
        inc_id = self.mgr.create_incident(title="Test", severity="medium", category="ddos")
        self.tm.add_event(inc_id, "step1", "First")
        self.tm.add_event(inc_id, "step2", "Second")
        self.tm.add_event(inc_id, "step3", "Third")

        events = self.tm.get_timeline(inc_id)
        descriptions = [e["description"] for e in events]
        self.assertIn("First", descriptions)
        idx_first = next(i for i, d in enumerate(descriptions) if "First" in d)
        idx_third = next(i for i, d in enumerate(descriptions) if "Third" in d)
        self.assertLess(idx_first, idx_third)


if __name__ == "__main__":
    unittest.main()
