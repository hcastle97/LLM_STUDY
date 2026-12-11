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


class SysmonParser:
    HEADER_PATTERN = re.compile(
        r"^\[(?P<timestamp>[^\]]+)\]\s+EventID=(?P<event_id>\d+)\s+"
        r"Computer=(?P<computer>\S+)\s+(?P<fields>.+)$"
    )
    KV_PATTERN = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')

    def parse(self, lines: List[str]) -> List[LogEntry]:
        entries = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            m = self.HEADER_PATTERN.match(line)
            if not m:
                continue

            ts = self._parse_timestamp(m.group("timestamp"))
            event_id = int(m.group("event_id"))
            computer = m.group("computer")

            fields = {}
            for kv in self.KV_PATTERN.finditer(m.group("fields")):
                key = kv.group(1)
                val = kv.group(2).strip('"')
                fields[key] = val

            extra = {"event_id": event_id, "computer": computer}
            extra.update(fields)

            source_ip = fields.get("DestinationIp") or fields.get("SourceIp")
            message = self._build_message(event_id, fields)
            severity = "warning" if event_id in (3, 22) else "info"

            entries.append(LogEntry(
                timestamp=ts,
                source_ip=source_ip,
                message=message,
                raw=line,
                log_type="sysmon",
                severity=severity,
                extra=extra,
            ))
        return entries

    @staticmethod
    def _parse_timestamp(ts_str: str) -> Optional[datetime]:
        try:
            cleaned = ts_str.replace(",", ".")
            if "+" in cleaned or cleaned.endswith("Z"):
                from datetime import timezone, timedelta as td
                base = cleaned
                tz_offset = None
                if cleaned.endswith("Z"):
                    base = cleaned[:-1]
                    tz_offset = timezone.utc
                elif "+" in cleaned.split("T", 1)[-1]:
                    idx = cleaned.rindex("+")
                    base = cleaned[:idx]
                    hh, mm = cleaned[idx+1:].split(":")
                    tz_offset = timezone(td(hours=int(hh), minutes=int(mm)))
                elif cleaned.count("-") > 2:
                    idx = cleaned.rindex("-")
                    base = cleaned[:idx]
                    hh, mm = cleaned[idx+1:].split(":")
                    tz_offset = timezone(td(hours=-int(hh), minutes=-int(mm)))
                if "." in base:
                    dt = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S.%f")
                else:
                    dt = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S")
                if tz_offset:
                    dt = dt.replace(tzinfo=tz_offset)
                return dt
            return datetime.fromisoformat(cleaned)
        except (ValueError, IndexError):
            return None

    @staticmethod
    def _build_message(event_id: int, fields: dict) -> str:
        if event_id == 1:
            return f"Process Create: {fields.get('Process', '?')} by {fields.get('User', '?')}"
        if event_id == 3:
            return f"Network Connection: {fields.get('DestinationIp', '?')}:{fields.get('DestinationPort', '?')}"
        if event_id == 7:
            return f"Image Loaded: {fields.get('ImageLoaded', '?')} by {fields.get('Process', '?')}"
        if event_id == 11:
            return f"File Create: {fields.get('TargetFilename', '?')}"
        if event_id == 22:
            return f"DNS Query: {fields.get('QueryName', '?')}"
        return f"Sysmon EventID={event_id}"


class ProxyParser:
    PATTERN = re.compile(
        r"(?P<timestamp>[\d.]+)\s+(?P<duration>\d+)\s+(?P<client_ip>\S+)\s+"
        r"(?P<result>\S+)/(?P<status>\d+)\s+(?P<bytes>\d+)\s+(?P<method>\S+)\s+"
        r"(?P<url>\S+)\s+(?P<user>\S+)\s+(?P<hierarchy>\S+)\s+(?P<content_type>\S+)"
    )

    def parse(self, lines: List[str]) -> List[LogEntry]:
        entries = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            m = self.PATTERN.match(line)
            if not m:
                continue

            ts = self._parse_timestamp(m.group("timestamp"))
            status = int(m.group("status"))
            severity = "warning" if status >= 400 else "info"

            entries.append(LogEntry(
                timestamp=ts,
                source_ip=m.group("client_ip"),
                message=f'{m.group("method")} {m.group("url")} {status}',
                raw=line,
                log_type="proxy",
                severity=severity,
                extra={
                    "method": m.group("method"),
                    "url": m.group("url"),
                    "status": status,
                    "bytes": int(m.group("bytes")),
                    "result_code": m.group("result"),
                    "hierarchy": m.group("hierarchy"),
                    "content_type": m.group("content_type"),
                    "duration": int(m.group("duration")),
                },
            ))
        return entries

    @staticmethod
    def _parse_timestamp(ts_str: str) -> Optional[datetime]:
        try:
            return datetime.fromtimestamp(float(ts_str))
        except (ValueError, OSError):
            return None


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
