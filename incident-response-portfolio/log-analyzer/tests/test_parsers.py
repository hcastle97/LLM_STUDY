"""Tests for log parsers."""

import unittest
from log_analyzer.parsers import (
    SyslogParser, ApacheParser, NginxParser, IptablesParser, AuthLogParser,
    SysmonParser, ProxyParser,
)


class TestSyslogParser(unittest.TestCase):
    def setUp(self):
        self.parser = SyslogParser()

    def test_parse_basic(self):
        lines = [
            "Dec 10 08:00:00 webserver systemd[1]: Started nginx.service",
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].log_type, "syslog")
        self.assertEqual(entries[0].extra["host"], "webserver")
        self.assertEqual(entries[0].extra["process"], "systemd")
        self.assertEqual(entries[0].extra["pid"], "1")
        self.assertIn("Started nginx", entries[0].message)

    def test_parse_without_pid(self):
        lines = ["Dec 10 08:00:00 host kernel: some message"]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)
        self.assertIsNone(entries[0].extra["pid"])

    def test_skip_empty_lines(self):
        lines = ["", "  ", "Dec 10 08:00:00 host kernel: msg"]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)


class TestApacheParser(unittest.TestCase):
    def setUp(self):
        self.parser = ApacheParser()

    def test_parse_200(self):
        lines = [
            '192.168.1.1 - user [10/Dec/2024:08:00:01 +0900] "GET /index.html HTTP/1.1" 200 5120',
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)
        e = entries[0]
        self.assertEqual(e.source_ip, "192.168.1.1")
        self.assertEqual(e.extra["method"], "GET")
        self.assertEqual(e.extra["path"], "/index.html")
        self.assertEqual(e.extra["status"], 200)
        self.assertEqual(e.severity, "info")
        self.assertEqual(e.log_type, "apache")

    def test_parse_404(self):
        lines = [
            '10.0.0.1 - - [10/Dec/2024:09:00:00 +0900] "GET /missing HTTP/1.1" 404 128',
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(entries[0].extra["status"], 404)
        self.assertEqual(entries[0].severity, "error")

    def test_parse_multiple(self):
        lines = [
            '1.1.1.1 - - [10/Dec/2024:08:00:00 +0900] "GET / HTTP/1.1" 200 100',
            '2.2.2.2 - - [10/Dec/2024:08:00:01 +0900] "POST /api HTTP/1.1" 201 50',
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 2)


class TestNginxParser(unittest.TestCase):
    def test_sets_nginx_type(self):
        parser = NginxParser()
        lines = [
            '10.0.0.1 - - [10/Dec/2024:08:00:00 +0900] "GET / HTTP/1.1" 200 512',
        ]
        entries = parser.parse(lines)
        self.assertEqual(entries[0].log_type, "nginx")


class TestIptablesParser(unittest.TestCase):
    def setUp(self):
        self.parser = IptablesParser()

    def test_parse_drop(self):
        lines = [
            "Dec 10 08:10:00 firewall kernel: [UFW BLOCK] IN=eth0 OUT= MAC=aa:bb SRC=10.0.0.50 DST=192.168.1.10 LEN=60 PROTO=TCP SPT=54321 DPT=22 DROP",
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)
        e = entries[0]
        self.assertEqual(e.source_ip, "10.0.0.50")
        self.assertEqual(e.extra["action"], "DROP")
        self.assertEqual(e.extra["dpt"], "22")
        self.assertEqual(e.extra["proto"], "TCP")
        self.assertEqual(e.severity, "warning")

    def test_parse_accept(self):
        lines = [
            "Dec 10 09:00:00 firewall kernel: IN=eth0 SRC=192.168.1.1 DST=192.168.1.10 PROTO=TCP SPT=50100 DPT=443 ACCEPT",
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].extra["action"], "ACCEPT")
        self.assertEqual(entries[0].severity, "info")


class TestAuthLogParser(unittest.TestCase):
    def setUp(self):
        self.parser = AuthLogParser()

    def test_parse_failed(self):
        lines = [
            "Dec 10 08:15:32 webserver sshd[12346]: Failed password for root from 10.0.0.50 port 48201 ssh2",
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)
        e = entries[0]
        self.assertEqual(e.source_ip, "10.0.0.50")
        self.assertEqual(e.extra["auth_type"], "failed")
        self.assertEqual(e.extra["user"], "root")
        self.assertEqual(e.severity, "warning")

    def test_parse_accepted(self):
        lines = [
            "Dec 10 08:12:01 webserver sshd[12345]: Accepted password for admin from 192.168.1.100 port 52413 ssh2",
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].extra["auth_type"], "accepted")
        self.assertEqual(entries[0].severity, "info")

    def test_parse_invalid_user(self):
        lines = [
            "Dec 10 08:20:15 webserver sshd[12354]: Invalid user guest from 203.0.113.42",
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].extra["auth_type"], "invalid_user")
        self.assertEqual(entries[0].extra["user"], "guest")
        self.assertEqual(entries[0].source_ip, "203.0.113.42")

    def test_parse_failed_invalid_user(self):
        lines = [
            "Dec 10 08:16:01 webserver sshd[12352]: Failed password for invalid user test from 10.0.0.50 port 48207 ssh2",
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].extra["auth_type"], "failed")


class TestSysmonParser(unittest.TestCase):
    def setUp(self):
        self.parser = SysmonParser()

    def test_parse_event_id_1(self):
        lines = [
            '[2023-03-29T09:00:00.000+09:00] EventID=1 Computer=DESKTOP-SEC042 Process=C:\\Program_Files\\3CXDesktopApp\\3CXDesktopApp.exe ParentProcess=C:\\Windows\\explorer.exe User=SECURETECH\\j.kim CommandLine="3CXDesktopApp.exe"',
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)
        e = entries[0]
        self.assertEqual(e.log_type, "sysmon")
        self.assertEqual(e.extra["event_id"], 1)
        self.assertEqual(e.extra["computer"], "DESKTOP-SEC042")
        self.assertIn("Process Create", e.message)
        self.assertEqual(e.severity, "info")

    def test_parse_event_id_3(self):
        lines = [
            "[2023-03-29T09:05:00.000+09:00] EventID=3 Computer=DESKTOP-SEC042 Process=3CXDesktopApp.exe DestinationIp=185.169.0.100 DestinationPort=443 Protocol=tcp",
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)
        e = entries[0]
        self.assertEqual(e.source_ip, "185.169.0.100")
        self.assertIn("Network Connection", e.message)
        self.assertEqual(e.severity, "warning")

    def test_parse_event_id_7(self):
        lines = [
            "[2023-03-29T09:00:01.000+09:00] EventID=7 Computer=DESKTOP-SEC042 ImageLoaded=C:\\Windows\\System32\\ffmpeg.dll Process=3CXDesktopApp.exe Signed=true",
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)
        self.assertIn("Image Loaded", entries[0].message)
        self.assertIn("ffmpeg.dll", entries[0].message)

    def test_parse_event_id_22(self):
        lines = [
            "[2023-03-29T09:04:00.000+09:00] EventID=22 Computer=DESKTOP-SEC042 QueryName=raw.githubusercontent.com QueryResults=185.199.108.133 Process=3CXDesktopApp.exe",
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)
        self.assertIn("DNS Query", entries[0].message)
        self.assertEqual(entries[0].extra["QueryName"], "raw.githubusercontent.com")

    def test_skip_empty_lines(self):
        lines = ["", "  ", "[2023-03-29T09:00:00.000+09:00] EventID=1 Computer=HOST Process=test.exe User=admin"]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)


class TestProxyParser(unittest.TestCase):
    def setUp(self):
        self.parser = ProxyParser()

    def test_parse_200(self):
        lines = [
            "1680055500.000      5 172.16.10.42 TCP_MISS/200 15234 GET https://www.example.com/page - DIRECT/93.184.216.34 text/html",
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)
        e = entries[0]
        self.assertEqual(e.log_type, "proxy")
        self.assertEqual(e.source_ip, "172.16.10.42")
        self.assertEqual(e.extra["method"], "GET")
        self.assertEqual(e.extra["url"], "https://www.example.com/page")
        self.assertEqual(e.extra["status"], 200)
        self.assertEqual(e.severity, "info")

    def test_parse_403(self):
        lines = [
            "1680055600.000     10 172.16.10.42 TCP_DENIED/403 500 GET https://blocked.example.com/ - NONE/- text/html",
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].extra["status"], 403)
        self.assertEqual(entries[0].severity, "warning")

    def test_skip_empty_lines(self):
        lines = ["", "  ", "1680055500.000      1 10.0.0.1 TCP_HIT/200 1024 GET http://test.com/ - DIRECT/10.0.0.2 text/html"]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 1)

    def test_parse_multiple(self):
        lines = [
            "1680055500.000      1 10.0.0.1 TCP_HIT/200 1024 GET http://a.com/ - DIRECT/1.1.1.1 text/html",
            "1680055501.000      2 10.0.0.2 TCP_MISS/301 512 GET http://b.com/ - DIRECT/2.2.2.2 text/html",
        ]
        entries = self.parser.parse(lines)
        self.assertEqual(len(entries), 2)


if __name__ == "__main__":
    unittest.main()
