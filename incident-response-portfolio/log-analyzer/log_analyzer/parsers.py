"""Log parsers for various security log formats."""

import re
from datetime import datetime
from typing import List, Optional

from .models import LogEntry

MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def _parse_syslog_timestamp(ts_str: str) -> Optional[datetime]:
    try:
        parts = ts_str.split()
        month = MONTH_MAP.get(parts[0])
        day = int(parts[1])
        time_parts = parts[2].split(":")
        return datetime(
            year=datetime.now().year, month=month, day=day,
            hour=int(time_parts[0]), minute=int(time_parts[1]),
            second=int(time_parts[2]),
        )
    except (ValueError, IndexError, TypeError):
        return None


class SyslogParser:
    PATTERN = re.compile(
        r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<host>\S+)\s+"
        r"(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?:\s+"
        r"(?P<message>.+)$"
    )

    def parse(self, lines: List[str]) -> List[LogEntry]:
        entries = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            m = self.PATTERN.match(line)
            if m:
                entries.append(LogEntry(
                    timestamp=_parse_syslog_timestamp(m.group("timestamp")),
                    source_ip=None,
                    message=m.group("message"),
                    raw=line,
                    log_type="syslog",
                    extra={
                        "host": m.group("host"),
                        "process": m.group("process"),
                        "pid": m.group("pid"),
                    },
                ))
        return entries


class ApacheParser:
    PATTERN = re.compile(
        r'^(?P<ip>\S+)\s+\S+\s+\S+\s+'
        r'\[(?P<timestamp>[^\]]+)\]\s+'
        r'"(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+'
        r'(?P<status>\d{3})\s+(?P<size>\S+)'
    )

    def parse(self, lines: List[str]) -> List[LogEntry]:
        entries = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            m = self.PATTERN.match(line)
            if m:
                ts = self._parse_timestamp(m.group("timestamp"))
                status = int(m.group("status"))
                severity = "error" if status >= 400 else "info"
                entries.append(LogEntry(
                    timestamp=ts,
                    source_ip=m.group("ip"),
                    message=f'{m.group("method")} {m.group("path")} {status}',
                    raw=line,
                    log_type="apache",
                    severity=severity,
                    extra={
                        "method": m.group("method"),
                        "path": m.group("path"),
                        "status": status,
                        "size": m.group("size"),
                    },
                ))
        return entries

    @staticmethod
    def _parse_timestamp(ts_str: str) -> Optional[datetime]:
        try:
            return datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            try:
                return datetime.strptime(ts_str.split()[0], "%d/%b/%Y:%H:%M:%S")
            except ValueError:
                return None


class NginxParser(ApacheParser):
    """Nginx combined log format is identical to Apache combined."""

    def parse(self, lines: List[str]) -> List[LogEntry]:
        entries = super().parse(lines)
        for e in entries:
            e.log_type = "nginx"
        return entries


class IptablesParser:
    PATTERN = re.compile(
        r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"\S+\s+kernel:.*?"
        r"SRC=(?P<src>\S+).*?"
        r"DST=(?P<dst>\S+).*?"
        r"PROTO=(?P<proto>\S+)"
        r"(?:.*?SPT=(?P<spt>\d+))?"
        r"(?:.*?DPT=(?P<dpt>\d+))?"
        r".*?(?P<action>DROP|REJECT|ACCEPT)"
    )

    def parse(self, lines: List[str]) -> List[LogEntry]:
        entries = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            m = self.PATTERN.match(line)
            if m:
                action = m.group("action")
                severity = "warning" if action in ("DROP", "REJECT") else "info"
                entries.append(LogEntry(
                    timestamp=_parse_syslog_timestamp(m.group("timestamp")),
                    source_ip=m.group("src"),
                    message=f'{action} {m.group("proto")} {m.group("src")}:{m.group("spt") or "?"} -> {m.group("dst")}:{m.group("dpt") or "?"}',
                    raw=line,
                    log_type="iptables",
                    severity=severity,
                    extra={
                        "action": action,
                        "src": m.group("src"),
                        "dst": m.group("dst"),
                        "proto": m.group("proto"),
                        "spt": m.group("spt"),
                        "dpt": m.group("dpt"),
                    },
                ))
        return entries


class AuthLogParser:
    PATTERNS = {
        "failed": re.compile(
            r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+\S+?(?:\[\d+\])?:\s+"
            r"(?P<message>Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+ \S+)$"
        ),
        "accepted": re.compile(
            r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+\S+?(?:\[\d+\])?:\s+"
            r"(?P<message>Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port \d+ \S+)$"
        ),
        "invalid_user": re.compile(
            r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+\S+?(?:\[\d+\])?:\s+"
            r"(?P<message>Invalid user (?P<user>\S+) from (?P<ip>\S+)).*$"
        ),
        "generic": re.compile(
            r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+\S+?(?:\[\d+\])?:\s+(?P<message>.+)$"
        ),
    }

    def parse(self, lines: List[str]) -> List[LogEntry]:
        entries = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            for ptype, pattern in self.PATTERNS.items():
                m = pattern.match(line)
                if m:
                    severity = "warning" if ptype in ("failed", "invalid_user") else "info"
                    entries.append(LogEntry(
                        timestamp=_parse_syslog_timestamp(m.group("timestamp")),
                        source_ip=m.groupdict().get("ip"),
                        message=m.group("message"),
                        raw=line,
                        log_type="auth",
                        severity=severity,
                        extra={
                            "auth_type": ptype,
                            "user": m.groupdict().get("user"),
                        },
                    ))
                    break
        return entries
