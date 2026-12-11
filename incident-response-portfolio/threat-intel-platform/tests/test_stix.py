"""Unit tests for STIX 2.1 export."""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from stix_export import ioc_to_stix_indicator, export_to_stix_bundle, export_to_stix_json


class TestSTIXExport(unittest.TestCase):
    def _make_ioc(self, **kwargs):
        defaults = {
            "id": 1, "type": "ip", "value": "1.2.3.4",
            "threat_type": "malware", "severity": "high", "confidence": 90,
            "source": "test", "description": "Test", "tags": "test",
            "first_seen": "2024-01-01T00:00:00+00:00",
            "created_at": "2024-01-01T00:00:00+00:00",
            "updated_at": "2024-01-01T00:00:00+00:00",
        }
        defaults.update(kwargs)
        return defaults

    def test_ip_indicator(self):
        indicator = ioc_to_stix_indicator(self._make_ioc())
        self.assertEqual(indicator["type"], "indicator")
        self.assertEqual(indicator["spec_version"], "2.1")
        self.assertIn("ipv4-addr:value", indicator["pattern"])
        self.assertIn("1.2.3.4", indicator["pattern"])
        self.assertTrue(indicator["id"].startswith("indicator--"))

    def test_domain_indicator(self):
        indicator = ioc_to_stix_indicator(self._make_ioc(type="domain", value="evil.com"))
        self.assertIn("domain-name:value", indicator["pattern"])

    def test_md5_indicator(self):
        indicator = ioc_to_stix_indicator(self._make_ioc(type="md5", value="abc123"))
        self.assertIn("file:hashes.'MD5'", indicator["pattern"])

    def test_sha256_indicator(self):
        indicator = ioc_to_stix_indicator(self._make_ioc(type="sha256", value="def456"))
        self.assertIn("file:hashes.'SHA-256'", indicator["pattern"])

    def test_url_indicator(self):
        indicator = ioc_to_stix_indicator(self._make_ioc(type="url", value="https://evil.com/mal"))
        self.assertIn("url:value", indicator["pattern"])

    def test_bundle(self):
        iocs = [self._make_ioc(), self._make_ioc(type="domain", value="evil.com")]
        bundle = export_to_stix_bundle(iocs)
        self.assertEqual(bundle["type"], "bundle")
        self.assertTrue(bundle["id"].startswith("bundle--"))
        self.assertEqual(len(bundle["objects"]), 2)

    def test_json_export(self):
        iocs = [self._make_ioc()]
        result = export_to_stix_json(iocs)
        parsed = json.loads(result)
        self.assertEqual(parsed["type"], "bundle")
        self.assertEqual(len(parsed["objects"]), 1)

    def test_confidence_preserved(self):
        indicator = ioc_to_stix_indicator(self._make_ioc(confidence=75))
        self.assertEqual(indicator["confidence"], 75)

    def test_empty_export(self):
        bundle = export_to_stix_bundle([])
        self.assertEqual(len(bundle["objects"]), 0)


if __name__ == "__main__":
    unittest.main()
