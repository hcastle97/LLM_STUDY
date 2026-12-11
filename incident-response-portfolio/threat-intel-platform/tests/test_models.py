"""Unit tests for IOC database models."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from models import init_db, add_ioc, search_iocs, get_ioc_by_id, update_ioc, delete_ioc, get_statistics


class TestModels(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        init_db(self.db_path)

    def tearDown(self):
        os.close(self.db_fd)
        os.unlink(self.db_path)

    def _add_sample(self, **kwargs):
        defaults = {
            "ioc_type": "ip", "value": "192.168.1.1",
            "threat_type": "malware", "severity": "high",
            "confidence": 90, "source": "test",
            "description": "Test IOC", "tags": "test",
            "db_path": self.db_path,
        }
        defaults.update(kwargs)
        return add_ioc(**defaults)

    def test_add_and_get(self):
        ioc_id = self._add_sample()
        self.assertIsNotNone(ioc_id)
        ioc = get_ioc_by_id(ioc_id, db_path=self.db_path)
        self.assertEqual(ioc["value"], "192.168.1.1")
        self.assertEqual(ioc["type"], "ip")
        self.assertEqual(ioc["severity"], "high")

    def test_add_duplicate_fails(self):
        self._add_sample()
        with self.assertRaises(Exception):
            self._add_sample()

    def test_search_by_query(self):
        self._add_sample()
        self._add_sample(value="10.0.0.1", description="Another IOC")
        results = search_iocs(query="192.168", db_path=self.db_path)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["value"], "192.168.1.1")

    def test_search_by_type(self):
        self._add_sample()
        self._add_sample(ioc_type="domain", value="evil.com")
        results = search_iocs(ioc_type="domain", db_path=self.db_path)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["type"], "domain")

    def test_search_by_severity(self):
        self._add_sample(severity="critical")
        self._add_sample(value="10.0.0.1", severity="low")
        results = search_iocs(severity="critical", db_path=self.db_path)
        self.assertEqual(len(results), 1)

    def test_update(self):
        ioc_id = self._add_sample()
        update_ioc(ioc_id, severity="critical", db_path=self.db_path)
        ioc = get_ioc_by_id(ioc_id, db_path=self.db_path)
        self.assertEqual(ioc["severity"], "critical")

    def test_delete_soft(self):
        ioc_id = self._add_sample()
        self.assertTrue(delete_ioc(ioc_id, db_path=self.db_path))
        results = search_iocs(active_only=True, db_path=self.db_path)
        self.assertEqual(len(results), 0)
        ioc = get_ioc_by_id(ioc_id, db_path=self.db_path)
        self.assertEqual(ioc["is_active"], 0)

    def test_statistics(self):
        self._add_sample()
        self._add_sample(ioc_type="domain", value="evil.com", severity="critical")
        self._add_sample(ioc_type="md5", value="abc123", severity="low")
        stats = get_statistics(db_path=self.db_path)
        self.assertEqual(stats["total"], 3)
        self.assertEqual(stats["by_type"]["ip"], 1)
        self.assertEqual(stats["by_type"]["domain"], 1)
        self.assertIn("critical", stats["by_severity"])

    def test_search_pagination(self):
        for i in range(5):
            self._add_sample(value=f"10.0.0.{i}")
        results = search_iocs(limit=2, offset=0, db_path=self.db_path)
        self.assertEqual(len(results), 2)
        results2 = search_iocs(limit=2, offset=2, db_path=self.db_path)
        self.assertEqual(len(results2), 2)
        self.assertNotEqual(results[0]["id"], results2[0]["id"])

    def test_get_nonexistent(self):
        self.assertIsNone(get_ioc_by_id(9999, db_path=self.db_path))


class TestIOCTypes(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        init_db(self.db_path)

    def tearDown(self):
        os.close(self.db_fd)
        os.unlink(self.db_path)

    def test_all_types(self):
        types = {
            "ip": "1.2.3.4",
            "domain": "example.com",
            "md5": "d41d8cd98f00b204e9800998ecf8427e",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb924",
            "url": "https://example.com/malware",
            "email": "bad@example.com",
        }
        for t, v in types.items():
            ioc_id = add_ioc(ioc_type=t, value=v, db_path=self.db_path)
            ioc = get_ioc_by_id(ioc_id, db_path=self.db_path)
            self.assertEqual(ioc["type"], t)
            self.assertEqual(ioc["value"], v)

    def test_invalid_type_rejected(self):
        with self.assertRaises(Exception):
            add_ioc(ioc_type="invalid", value="test", db_path=self.db_path)


if __name__ == "__main__":
    unittest.main()
