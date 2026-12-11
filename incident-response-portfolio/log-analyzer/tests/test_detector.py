"""Tests for the anomaly detection engine."""

import unittest
from datetime import datetime

from log_analyzer.detector import AnomalyDetector
from log_analyzer.models import LogEntry


def _auth_failed(ip: str) -> LogEntry:
    return LogEntry(
        timestamp=datetime(2024, 12, 10, 8, 15, 0),
        source_ip=ip,
        message=f"Failed password for root from {ip}",
        raw="",
        log_type="auth",
        severity="warning",
        extra={"auth_type": "failed", "user": "root"},
    )


def _iptables_drop(ip: str, dpt: str) -> LogEntry:
    return LogEntry(
        timestamp=datetime(2024, 12, 10, 8, 10, 0),
        source_ip=ip,
        message=f"DROP TCP {ip}:? -> 192.168.1.10:{dpt}",
        raw="",
        log_type="iptables",
        severity="warning",
        extra={"action": "DROP", "src": ip, "dst": "192.168.1.10", "proto": "TCP", "dpt": dpt},
    )


def _web_request(ip: str, path: str, status: int, ts: datetime) -> LogEntry:
    return LogEntry(
        timestamp=ts,
        source_ip=ip,
        message=f"GET {path} {status}",
        raw="",
        log_type="apache",
        severity="error" if status >= 400 else "info",
        extra={"method": "GET", "path": path, "status": status},
    )


class TestBruteForceDetection(unittest.TestCase):
    def test_triggers_above_threshold(self):
        entries = [_auth_failed("10.0.0.50") for _ in range(6)]
        detector = AnomalyDetector(brute_force_threshold=5)
        alerts = detector._detect_brute_force(entries)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].alert_type, "brute_force")
        self.assertEqual(alerts[0].source_ip, "10.0.0.50")

    def test_no_trigger_below_threshold(self):
        entries = [_auth_failed("10.0.0.50") for _ in range(3)]
        detector = AnomalyDetector(brute_force_threshold=5)
        alerts = detector._detect_brute_force(entries)
        self.assertEqual(len(alerts), 0)


class TestPortScanDetection(unittest.TestCase):
    def test_triggers_many_ports(self):
        entries = [_iptables_drop("10.0.0.50", str(p)) for p in range(22, 35)]
        detector = AnomalyDetector(port_scan_threshold=10)
        alerts = detector._detect_port_scan(entries)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].alert_type, "port_scan")

    def test_no_trigger_few_ports(self):
        entries = [_iptables_drop("10.0.0.50", str(p)) for p in range(22, 25)]
        detector = AnomalyDetector(port_scan_threshold=10)
        alerts = detector._detect_port_scan(entries)
        self.assertEqual(len(alerts), 0)


class TestDDoSDetection(unittest.TestCase):
    def test_triggers_high_rate(self):
        base = datetime(2024, 12, 10, 8, 0, 0)
        entries = [
            _web_request("10.0.0.50", "/", 200, base.replace(second=i % 60))
            for i in range(120)
        ]
        detector = AnomalyDetector(ddos_threshold=100, ddos_window_seconds=60)
        alerts = detector._detect_ddos(entries)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].alert_type, "ddos_suspect")

    def test_no_trigger_low_rate(self):
        base = datetime(2024, 12, 10, 8, 0, 0)
        entries = [
            _web_request("10.0.0.50", "/", 200, base.replace(second=i))
            for i in range(10)
        ]
        detector = AnomalyDetector(ddos_threshold=100)
        alerts = detector._detect_ddos(entries)
        self.assertEqual(len(alerts), 0)


class TestUnauthorizedAccessDetection(unittest.TestCase):
    def test_detects_suspicious_paths(self):
        base = datetime(2024, 12, 10, 8, 0, 0)
        entries = [
            _web_request("10.0.0.50", "/wp-admin", 403, base),
            _web_request("10.0.0.50", "/phpmyadmin", 404, base),
            _web_request("10.0.0.50", "/.env", 403, base),
        ]
        detector = AnomalyDetector()
        alerts = detector._detect_unauthorized_access(entries)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].alert_type, "unauthorized_access")
        self.assertEqual(alerts[0].evidence_count, 3)

    def test_no_alert_for_normal_paths(self):
        base = datetime(2024, 12, 10, 8, 0, 0)
        entries = [
            _web_request("192.168.1.1", "/", 200, base),
            _web_request("192.168.1.1", "/api/status", 200, base),
        ]
        detector = AnomalyDetector()
        alerts = detector._detect_unauthorized_access(entries)
        self.assertEqual(len(alerts), 0)


class TestFullDetection(unittest.TestCase):
    def test_detect_combines_all(self):
        entries = [_auth_failed("10.0.0.50") for _ in range(6)]
        entries += [_iptables_drop("10.0.0.50", str(p)) for p in range(22, 35)]
        detector = AnomalyDetector(brute_force_threshold=5, port_scan_threshold=10)
        alerts = detector.detect(entries)
        types = {a.alert_type for a in alerts}
        self.assertIn("brute_force", types)
        self.assertIn("port_scan", types)


if __name__ == "__main__":
    unittest.main()
