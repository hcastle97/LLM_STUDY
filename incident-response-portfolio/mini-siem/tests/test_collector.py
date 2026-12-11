"""Tests for the event collector/parser."""

import unittest
from datetime import datetime

from siem.collector import parse_syslog_line, parse_csv_line, collect_from_file
from siem.models import EventType


class TestSyslogParser(unittest.TestCase):
    def test_auth_failure(self):
        line = "Dec 10 14:20:01 webserver01 sshd[12340]: Failed password for admin from 192.168.1.100 port 52340"
        event = parse_syslog_line(line)
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, EventType.AUTH_FAILURE)
        self.assertEqual(event.username, "admin")
        self.assertEqual(event.source_ip, "192.168.1.100")
        self.assertEqual(event.source_port, 52340)
        self.assertEqual(event.hostname, "webserver01")
        self.assertEqual(event.process_name, "sshd")
        self.assertEqual(event.source_format, "syslog")

    def test_auth_failure_invalid_user(self):
        line = "Dec 10 14:22:00 webserver01 sshd[12360]: Failed password for invalid user test from 203.0.113.42 port 55001"
        event = parse_syslog_line(line)
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, EventType.AUTH_FAILURE)
        self.assertEqual(event.username, "test")
        self.assertEqual(event.source_ip, "203.0.113.42")

    def test_auth_success(self):
        line = "Dec 10 14:25:00 webserver01 sshd[12400]: Accepted publickey for deployer from 10.0.0.10 port 60001"
        event = parse_syslog_line(line)
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, EventType.AUTH_SUCCESS)
        self.assertEqual(event.username, "deployer")
        self.assertEqual(event.source_ip, "10.0.0.10")

    def test_firewall_deny(self):
        line = "Dec 10 15:00:01 fw01 iptables[1000]: action=deny src=198.51.100.23 dst=10.0.0.5 sport=49001 dport=22 proto=tcp"
        event = parse_syslog_line(line)
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, EventType.FIREWALL_DENY)
        self.assertEqual(event.source_ip, "198.51.100.23")
        self.assertEqual(event.dest_ip, "10.0.0.5")
        self.assertEqual(event.dest_port, 22)

    def test_firewall_allow(self):
        line = "Dec 10 15:01:00 fw01 iptables[1000]: action=allow src=10.0.0.10 dst=10.0.0.5 sport=50001 dport=22 proto=tcp"
        event = parse_syslog_line(line)
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, EventType.FIREWALL_ALLOW)

    def test_empty_line(self):
        self.assertIsNone(parse_syslog_line(""))
        self.assertIsNone(parse_syslog_line("   "))

    def test_unparseable_line(self):
        self.assertIsNone(parse_syslog_line("this is not a syslog line"))


class TestCsvParser(unittest.TestCase):
    def test_auth_success(self):
        line = "2026-12-10T14:00:00,10.0.0.100,,auth_success,svc_deploy,Successful login"
        event = parse_csv_line(line)
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, EventType.AUTH_SUCCESS)
        self.assertEqual(event.source_ip, "10.0.0.100")
        self.assertEqual(event.username, "svc_deploy")
        self.assertEqual(event.source_format, "csv")

    def test_auth_failure(self):
        line = "2026-12-10T14:10:00,192.168.1.50,,auth_failure,admin,Failed password"
        event = parse_csv_line(line)
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, EventType.AUTH_FAILURE)

    def test_header_line(self):
        self.assertIsNone(parse_csv_line("timestamp,source_ip,dest_ip,event_type,username,message"))

    def test_empty_fields(self):
        line = "2026-12-10T14:15:00,172.16.0.20,10.0.0.5,network_connection,,Outbound connection"
        event = parse_csv_line(line)
        self.assertIsNotNone(event)
        self.assertIsNone(event.username)
        self.assertEqual(event.dest_ip, "10.0.0.5")


class TestFileCollection(unittest.TestCase):
    def test_collect_syslog_file(self):
        from pathlib import Path
        sample = Path(__file__).parent.parent / "samples" / "auth_bruteforce.log"
        if not sample.exists():
            self.skipTest("Sample file not found")
        events = list(collect_from_file(sample))
        self.assertGreater(len(events), 0)
        auth_failures = [e for e in events if e.event_type == EventType.AUTH_FAILURE]
        self.assertGreater(len(auth_failures), 5)

    def test_collect_csv_file(self):
        from pathlib import Path
        sample = Path(__file__).parent.parent / "samples" / "mixed_events.csv"
        if not sample.exists():
            self.skipTest("Sample file not found")
        events = list(collect_from_file(sample))
        self.assertGreater(len(events), 0)


if __name__ == "__main__":
    unittest.main()
