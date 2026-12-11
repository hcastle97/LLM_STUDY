"""IOC database models and operations using SQLite."""

import sqlite3
import os
from datetime import datetime, timezone
from typing import Optional

DB_PATH = os.path.join(os.path.dirname(__file__), "data", "threat_intel.db")


def get_db(db_path: Optional[str] = None) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path or DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db(db_path: Optional[str] = None):
    conn = get_db(db_path)
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS ioc (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT NOT NULL CHECK(type IN ('ip', 'domain', 'md5', 'sha256', 'url', 'email')),
            value TEXT NOT NULL,
            threat_type TEXT NOT NULL DEFAULT 'unknown',
            severity TEXT NOT NULL DEFAULT 'medium' CHECK(severity IN ('low', 'medium', 'high', 'critical')),
            confidence INTEGER NOT NULL DEFAULT 50 CHECK(confidence BETWEEN 0 AND 100),
            source TEXT NOT NULL DEFAULT 'manual',
            description TEXT,
            tags TEXT,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            UNIQUE(type, value)
        );

        CREATE INDEX IF NOT EXISTS idx_ioc_type ON ioc(type);
        CREATE INDEX IF NOT EXISTS idx_ioc_severity ON ioc(severity);
        CREATE INDEX IF NOT EXISTS idx_ioc_value ON ioc(value);
        CREATE INDEX IF NOT EXISTS idx_ioc_created_at ON ioc(created_at);
        CREATE INDEX IF NOT EXISTS idx_ioc_is_active ON ioc(is_active);
    """)
    conn.commit()
    conn.close()


def add_ioc(ioc_type: str, value: str, threat_type: str = "unknown",
            severity: str = "medium", confidence: int = 50,
            source: str = "manual", description: str = "",
            tags: str = "", db_path: Optional[str] = None) -> int:
    now = datetime.now(timezone.utc).isoformat()
    conn = get_db(db_path)
    try:
        cursor = conn.execute(
            """INSERT INTO ioc (type, value, threat_type, severity, confidence,
               source, description, tags, first_seen, last_seen, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (ioc_type, value.strip(), threat_type, severity, confidence,
             source, description, tags, now, now, now, now)
        )
        conn.commit()
        return cursor.lastrowid
    finally:
        conn.close()


def search_iocs(query: Optional[str] = None, ioc_type: Optional[str] = None,
                severity: Optional[str] = None, source: Optional[str] = None,
                date_from: Optional[str] = None, date_to: Optional[str] = None,
                active_only: bool = True, limit: int = 100, offset: int = 0,
                db_path: Optional[str] = None) -> list[dict]:
    conn = get_db(db_path)
    conditions = []
    params = []

    if query:
        conditions.append("(value LIKE ? OR description LIKE ? OR tags LIKE ?)")
        params.extend([f"%{query}%"] * 3)
    if ioc_type:
        conditions.append("type = ?")
        params.append(ioc_type)
    if severity:
        conditions.append("severity = ?")
        params.append(severity)
    if source:
        conditions.append("source = ?")
        params.append(source)
    if date_from:
        conditions.append("created_at >= ?")
        params.append(date_from)
    if date_to:
        conditions.append("created_at <= ?")
        params.append(date_to)
    if active_only:
        conditions.append("is_active = 1")

    where = "WHERE " + " AND ".join(conditions) if conditions else ""
    sql = f"SELECT * FROM ioc {where} ORDER BY created_at DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_ioc_by_id(ioc_id: int, db_path: Optional[str] = None) -> Optional[dict]:
    conn = get_db(db_path)
    row = conn.execute("SELECT * FROM ioc WHERE id = ?", (ioc_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def update_ioc(ioc_id: int, **kwargs) -> bool:
    db_path = kwargs.pop("db_path", None)
    allowed = {"threat_type", "severity", "confidence", "source", "description",
               "tags", "is_active", "last_seen"}
    updates = {k: v for k, v in kwargs.items() if k in allowed}
    if not updates:
        return False

    updates["updated_at"] = datetime.now(timezone.utc).isoformat()
    set_clause = ", ".join(f"{k} = ?" for k in updates)
    values = list(updates.values()) + [ioc_id]

    conn = get_db(db_path)
    cursor = conn.execute(f"UPDATE ioc SET {set_clause} WHERE id = ?", values)
    conn.commit()
    affected = cursor.rowcount
    conn.close()
    return affected > 0


def delete_ioc(ioc_id: int, db_path: Optional[str] = None) -> bool:
    conn = get_db(db_path)
    cursor = conn.execute("UPDATE ioc SET is_active = 0, updated_at = ? WHERE id = ?",
                          (datetime.now(timezone.utc).isoformat(), ioc_id))
    conn.commit()
    affected = cursor.rowcount
    conn.close()
    return affected > 0


def get_statistics(db_path: Optional[str] = None) -> dict:
    conn = get_db(db_path)

    total = conn.execute("SELECT COUNT(*) FROM ioc WHERE is_active = 1").fetchone()[0]

    by_type = dict(conn.execute(
        "SELECT type, COUNT(*) FROM ioc WHERE is_active = 1 GROUP BY type"
    ).fetchall())

    by_severity = dict(conn.execute(
        "SELECT severity, COUNT(*) FROM ioc WHERE is_active = 1 GROUP BY severity"
    ).fetchall())

    by_source = dict(conn.execute(
        "SELECT source, COUNT(*) FROM ioc WHERE is_active = 1 GROUP BY source"
    ).fetchall())

    recent = [dict(r) for r in conn.execute(
        "SELECT * FROM ioc WHERE is_active = 1 ORDER BY created_at DESC LIMIT 10"
    ).fetchall()]

    daily_counts = [dict(r) for r in conn.execute(
        """SELECT DATE(created_at) as date, COUNT(*) as count
           FROM ioc WHERE is_active = 1
           GROUP BY DATE(created_at) ORDER BY date DESC LIMIT 30"""
    ).fetchall()]

    conn.close()
    return {
        "total": total,
        "by_type": by_type,
        "by_severity": by_severity,
        "by_source": by_source,
        "recent": recent,
        "daily_counts": daily_counts,
    }
