"""Event collectors for various log formats."""

import re
from datetime import datetime
from pathlib import Path
from typing import Iterator

from .models import EventType, NormalizedEvent

# Syslog: <priority>timestamp hostname process[pid]: message
SYSLOG_PATTERN = re.compile(
    r"^(?:<(\d+)>)?"
    r"(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
    r"(\S+)\s+"
    r"(\S+?)(?:\[(\d+)\])?:\s+"
    r"(.*)$"
)

# Auth log patterns
AUTH_FAILURE_PATTERN = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+) port (\d+)"
)
AUTH_SUCCESS_PATTERN = re.compile(
    r"Accepted (?:password|publickey) for (\S+) from (\S+) port (\d+)"
)

# Firewall log: JSON-ish format
FIREWALL_PATTERN = re.compile(
    r"action=(\w+)\s+src=(\S+)\s+dst=(\S+)\s+sport=(\d+)\s+dport=(\d+)(?:\s+proto=(\S+))?"
)

# CSV format: timestamp,source_ip,dest_ip,event_type,username,message
CSV_HEADER = "timestamp,source_ip,dest_ip,event_type,username,message"


def _parse_syslog_timestamp(ts_str: str, year: int | None = None) -> datetime:
    if year is None:
        year = datetime.now().year
    return datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")


def parse_syslog_line(line: str) -> NormalizedEvent | None:
    """Parse a single syslog-format line into a NormalizedEvent."""
    line = line.strip()
    if not line:
        return None

    match = SYSLOG_PATTERN.match(line)
    if not match:
        return None

    _priority, ts_str, hostname, process_name, _pid, message = match.groups()
    timestamp = _parse_syslog_timestamp(ts_str)

    event = NormalizedEvent(
        timestamp=timestamp,
        hostname=hostname,
        process_name=process_name,
        message=message,
        raw_log=line,
        source_format="syslog",
    )

    auth_fail = AUTH_FAILURE_PATTERN.search(message)
    if auth_fail:
        event.event_type = EventType.AUTH_FAILURE
        event.username = auth_fail.group(1)
        event.source_ip = auth_fail.group(2)
        event.source_port = int(auth_fail.group(3))
        return event

    auth_ok = AUTH_SUCCESS_PATTERN.search(message)
    if auth_ok:
        event.event_type = EventType.AUTH_SUCCESS
        event.username = auth_ok.group(1)
        event.source_ip = auth_ok.group(2)
        event.source_port = int(auth_ok.group(3))
        return event

    fw = FIREWALL_PATTERN.search(message)
    if fw:
        action = fw.group(1).lower()
        event.event_type = (
            EventType.FIREWALL_ALLOW if action == "allow" else EventType.FIREWALL_DENY
        )
        event.source_ip = fw.group(2)
        event.dest_ip = fw.group(3)
        event.source_port = int(fw.group(4))
        event.dest_port = int(fw.group(5))
        return event

    return event


def parse_csv_line(line: str) -> NormalizedEvent | None:
    """Parse a CSV-format log line."""
    line = line.strip()
    if not line or line == CSV_HEADER:
        return None

    parts = line.split(",", 5)
    if len(parts) < 6:
        return None

    ts_str, src_ip, dst_ip, etype, username, message = parts

    try:
        timestamp = datetime.fromisoformat(ts_str)
    except ValueError:
        return None

    event_type = EventType.UNKNOWN
    for et in EventType:
        if et.value == etype:
            event_type = et
            break

    return NormalizedEvent(
        timestamp=timestamp,
        source_ip=src_ip or None,
        dest_ip=dst_ip or None,
        event_type=event_type,
        username=username or None,
        message=message,
        raw_log=line,
        source_format="csv",
    )


def detect_format(filepath: Path) -> str:
    """Auto-detect log file format from first non-empty line."""
    with open(filepath) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            if line == CSV_HEADER or "," in line and line.count(",") >= 4:
                return "csv"
            if SYSLOG_PATTERN.match(line):
                return "syslog"
            break
    return "unknown"


def collect_from_file(filepath: Path, fmt: str | None = None) -> Iterator[NormalizedEvent]:
    """Read a log file and yield normalized events."""
    path = Path(filepath)
    if fmt is None:
        fmt = detect_format(path)

    parser = {"syslog": parse_syslog_line, "csv": parse_csv_line}.get(fmt)
    if parser is None:
        return

    with open(path) as f:
        for line in f:
            event = parser(line)
            if event is not None:
                yield event
