"""SQLite-based event and alert storage."""

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Optional

from .models import Alert, EventType, NormalizedEvent, Severity

DEFAULT_DB = Path("siem.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    source_ip TEXT,
    dest_ip TEXT,
    source_port INTEGER,
    dest_port INTEGER,
    event_type TEXT NOT NULL,
    username TEXT,
    hostname TEXT,
    process_name TEXT,
    message TEXT,
    raw_log TEXT,
    source_format TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip);
CREATE INDEX IF NOT EXISTS idx_events_event_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_username ON events(username);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    rule_name TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT,
    matched_events TEXT,
    timestamp TEXT NOT NULL,
    metadata TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_name ON alerts(rule_name);
"""


class EventStore:
    def __init__(self, db_path: Path | str = DEFAULT_DB):
        self.db_path = Path(db_path)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    def close(self):
        self.conn.close()

    def insert_event(self, event: NormalizedEvent):
        self.conn.execute(
            """INSERT OR IGNORE INTO events
               (event_id, timestamp, source_ip, dest_ip, source_port, dest_port,
                event_type, username, hostname, process_name, message, raw_log, source_format)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event.event_id,
                event.timestamp.isoformat(),
                event.source_ip,
                event.dest_ip,
                event.source_port,
                event.dest_port,
                event.event_type.value,
                event.username,
                event.hostname,
                event.process_name,
                event.message,
                event.raw_log,
                event.source_format,
            ),
        )
        self.conn.commit()

    def insert_events(self, events: list[NormalizedEvent]):
        rows = [
            (
                e.event_id, e.timestamp.isoformat(), e.source_ip, e.dest_ip,
                e.source_port, e.dest_port, e.event_type.value, e.username,
                e.hostname, e.process_name, e.message, e.raw_log, e.source_format,
            )
            for e in events
        ]
        self.conn.executemany(
            """INSERT OR IGNORE INTO events
               (event_id, timestamp, source_ip, dest_ip, source_port, dest_port,
                event_type, username, hostname, process_name, message, raw_log, source_format)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            rows,
        )
        self.conn.commit()

    def insert_alert(self, alert: Alert):
        self.conn.execute(
            """INSERT OR IGNORE INTO alerts
               (alert_id, rule_name, severity, description, matched_events, timestamp, metadata)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                alert.alert_id,
                alert.rule_name,
                alert.severity.value,
                alert.description,
                json.dumps(alert.matched_events),
                alert.timestamp.isoformat(),
                json.dumps(alert.metadata),
            ),
        )
        self.conn.commit()

    def query_events(
        self,
        event_type: Optional[str] = None,
        source_ip: Optional[str] = None,
        username: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: int = 1000,
    ) -> list[dict]:
        conditions = []
        params: list = []

        if event_type:
            conditions.append("event_type = ?")
            params.append(event_type)
        if source_ip:
            conditions.append("source_ip = ?")
            params.append(source_ip)
        if username:
            conditions.append("username = ?")
            params.append(username)
        if start_time:
            conditions.append("timestamp >= ?")
            params.append(start_time.isoformat())
        if end_time:
            conditions.append("timestamp <= ?")
            params.append(end_time.isoformat())

        where = " AND ".join(conditions)
        query = "SELECT * FROM events"
        if where:
            query += f" WHERE {where}"
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        return [dict(row) for row in self.conn.execute(query, params).fetchall()]

    def query_alerts(
        self,
        severity: Optional[str] = None,
        rule_name: Optional[str] = None,
        limit: int = 100,
    ) -> list[dict]:
        conditions = []
        params: list = []

        if severity:
            conditions.append("severity = ?")
            params.append(severity)
        if rule_name:
            conditions.append("rule_name = ?")
            params.append(rule_name)

        where = " AND ".join(conditions)
        query = "SELECT * FROM alerts"
        if where:
            query += f" WHERE {where}"
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        rows = self.conn.execute(query, params).fetchall()
        results = []
        for row in rows:
            d = dict(row)
            d["matched_events"] = json.loads(d["matched_events"])
            d["metadata"] = json.loads(d["metadata"])
            results.append(d)
        return results

    def get_event_count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def get_alert_count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

    def get_events_in_window(
        self,
        event_type: str,
        field_name: str,
        field_value: str,
        start_time: datetime,
        end_time: datetime,
    ) -> list[dict]:
        """Get events matching criteria within a time window (for correlation)."""
        valid_fields = {"source_ip", "username", "hostname", "dest_ip", "dest_port"}
        if field_name not in valid_fields:
            raise ValueError(f"Invalid field: {field_name}")

        query = f"""
            SELECT * FROM events
            WHERE event_type = ? AND {field_name} = ?
              AND timestamp >= ? AND timestamp <= ?
            ORDER BY timestamp
        """
        params = (event_type, field_value, start_time.isoformat(), end_time.isoformat())
        return [dict(row) for row in self.conn.execute(query, params).fetchall()]
