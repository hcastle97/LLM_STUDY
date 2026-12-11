"""Unit tests for Flask web application."""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import models
from app import app


class TestWebApp(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        models.DB_PATH = self.db_path
        models.init_db(self.db_path)
        app.config["TESTING"] = True
        self.client = app.test_client()

    def tearDown(self):
        os.close(self.db_fd)
        os.unlink(self.db_path)

    def _add_sample_ioc(self):
        return models.add_ioc(
            ioc_type="ip", value="192.168.1.100",
            threat_type="malware", severity="high",
            confidence=90, source="test",
            db_path=self.db_path,
        )

    def test_dashboard(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Dashboard", resp.data)

    def test_ioc_list(self):
        self._add_sample_ioc()
        resp = self.client.get("/iocs")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"192.168.1.100", resp.data)

    def test_ioc_list_search(self):
        self._add_sample_ioc()
        resp = self.client.get("/iocs?q=192.168")
        self.assertIn(b"192.168.1.100", resp.data)

    def test_ioc_list_filter_type(self):
        self._add_sample_ioc()
        resp = self.client.get("/iocs?type=ip")
        self.assertIn(b"192.168.1.100", resp.data)
        resp2 = self.client.get("/iocs?type=domain")
        self.assertNotIn(b"192.168.1.100", resp2.data)

    def test_ioc_detail(self):
        ioc_id = self._add_sample_ioc()
        resp = self.client.get(f"/iocs/{ioc_id}")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"192.168.1.100", resp.data)

    def test_ioc_detail_not_found(self):
        resp = self.client.get("/iocs/9999", follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

    def test_ioc_add_page(self):
        resp = self.client.get("/iocs/add")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Add New IOC", resp.data)

    def test_ioc_add_post(self):
        resp = self.client.post("/iocs/add", data={
            "type": "domain", "value": "evil.example.com",
            "threat_type": "phishing", "severity": "high",
            "confidence": "85", "source": "test",
            "description": "Test domain", "tags": "phishing",
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"evil.example.com", resp.data)

    def test_ioc_delete(self):
        ioc_id = self._add_sample_ioc()
        resp = self.client.post(f"/iocs/{ioc_id}/delete", follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

    def test_export_page(self):
        resp = self.client.get("/export")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"STIX", resp.data)

    def test_export_stix(self):
        self._add_sample_ioc()
        resp = self.client.get("/export/stix")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self.assertEqual(data["type"], "bundle")
        self.assertGreater(len(data["objects"]), 0)

    # API tests
    def test_api_search(self):
        self._add_sample_ioc()
        resp = self.client.get("/api/iocs")
        data = json.loads(resp.data)
        self.assertGreater(data["count"], 0)

    def test_api_add(self):
        resp = self.client.post("/api/iocs",
            data=json.dumps({"type": "ip", "value": "10.0.0.1", "severity": "low"}),
            content_type="application/json")
        self.assertEqual(resp.status_code, 201)
        data = json.loads(resp.data)
        self.assertIn("id", data)

    def test_api_add_missing_field(self):
        resp = self.client.post("/api/iocs",
            data=json.dumps({"type": "ip"}),
            content_type="application/json")
        self.assertEqual(resp.status_code, 400)

    def test_api_get(self):
        ioc_id = self._add_sample_ioc()
        resp = self.client.get(f"/api/iocs/{ioc_id}")
        data = json.loads(resp.data)
        self.assertEqual(data["value"], "192.168.1.100")

    def test_api_get_not_found(self):
        resp = self.client.get("/api/iocs/9999")
        self.assertEqual(resp.status_code, 404)

    def test_api_delete(self):
        ioc_id = self._add_sample_ioc()
        resp = self.client.delete(f"/api/iocs/{ioc_id}")
        self.assertEqual(resp.status_code, 200)

    def test_api_stats(self):
        self._add_sample_ioc()
        resp = self.client.get("/api/stats")
        data = json.loads(resp.data)
        self.assertEqual(data["total"], 1)

    def test_api_export_stix(self):
        self._add_sample_ioc()
        resp = self.client.get("/api/export/stix")
        data = json.loads(resp.data)
        self.assertEqual(data["type"], "bundle")


if __name__ == "__main__":
    unittest.main()
