import unittest
import tempfile
import os
from ir_tool.models import IncidentManager


class TestIncidentManager(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.mgr = IncidentManager(self.db_path)

    def tearDown(self):
        self.mgr.close()
        os.close(self.db_fd)
        os.unlink(self.db_path)

    def test_create_incident(self):
        inc_id = self.mgr.create_incident(
            title="Test Incident",
            severity="high",
            category="malware",
            description="Test description",
        )
        self.assertEqual(inc_id, 1)
        inc = self.mgr.get_incident(inc_id)
        self.assertEqual(inc["title"], "Test Incident")
        self.assertEqual(inc["severity"], "high")
        self.assertEqual(inc["status"], "open")

    def test_list_incidents(self):
        self.mgr.create_incident(title="A", severity="high", category="malware")
        self.mgr.create_incident(title="B", severity="low", category="phishing")
        self.mgr.create_incident(title="C", severity="high", category="malware")

        all_incidents = self.mgr.list_incidents()
        self.assertEqual(len(all_incidents), 3)

        high_only = self.mgr.list_incidents(severity="high")
        self.assertEqual(len(high_only), 2)

        malware_only = self.mgr.list_incidents(category="malware")
        self.assertEqual(len(malware_only), 2)

    def test_update_status(self):
        inc_id = self.mgr.create_incident(title="Test", severity="medium", category="ddos")
        self.mgr.update_status(inc_id, "investigating")
        inc = self.mgr.get_incident(inc_id)
        self.assertEqual(inc["status"], "investigating")

    def test_close_sets_closed_at(self):
        inc_id = self.mgr.create_incident(title="Test", severity="low", category="phishing")
        self.mgr.update_status(inc_id, "closed")
        inc = self.mgr.get_incident(inc_id)
        self.assertEqual(inc["status"], "closed")
        self.assertIsNotNone(inc["closed_at"])

    def test_assign(self):
        inc_id = self.mgr.create_incident(title="Test", severity="high", category="malware")
        self.mgr.assign(inc_id, "김보안")
        inc = self.mgr.get_incident(inc_id)
        self.assertEqual(inc["assignee"], "김보안")

    def test_get_nonexistent(self):
        self.assertIsNone(self.mgr.get_incident(999))


if __name__ == "__main__":
    unittest.main()
