from datetime import datetime
from ir_tool.db import get_connection, init_db


class IncidentManager:
    def __init__(self, db_path=None):
        self.conn = init_db(db_path)

    def create_incident(self, title, severity, category, description=None,
                        assignee=None, source_ip=None, affected_assets=None):
        cursor = self.conn.execute(
            """INSERT INTO incidents (title, description, severity, category, assignee, source_ip, affected_assets)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (title, description, severity, category, assignee, source_ip, affected_assets)
        )
        self.conn.commit()
        incident_id = cursor.lastrowid

        self.conn.execute(
            """INSERT INTO timeline_events (incident_id, event_type, description, actor)
               VALUES (?, 'created', ?, 'system')""",
            (incident_id, f"인시던트 생성: {title}")
        )
        self.conn.commit()
        return incident_id

    def get_incident(self, incident_id):
        row = self.conn.execute(
            "SELECT * FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone()
        return dict(row) if row else None

    def list_incidents(self, status=None, severity=None, category=None):
        query = "SELECT * FROM incidents WHERE 1=1"
        params = []
        if status:
            query += " AND status = ?"
            params.append(status)
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if category:
            query += " AND category = ?"
            params.append(category)
        query += " ORDER BY created_at DESC"
        return [dict(r) for r in self.conn.execute(query, params).fetchall()]

    def update_status(self, incident_id, new_status):
        now = datetime.now().isoformat(sep=" ", timespec="seconds")
        closed_at = now if new_status == "closed" else None

        self.conn.execute(
            "UPDATE incidents SET status = ?, updated_at = ?, closed_at = COALESCE(?, closed_at) WHERE id = ?",
            (new_status, now, closed_at, incident_id)
        )
        self.conn.execute(
            """INSERT INTO timeline_events (incident_id, event_type, description, actor)
               VALUES (?, 'status_change', ?, 'system')""",
            (incident_id, f"상태 변경: {new_status}")
        )
        self.conn.commit()

    def assign(self, incident_id, assignee):
        now = datetime.now().isoformat(sep=" ", timespec="seconds")
        self.conn.execute(
            "UPDATE incidents SET assignee = ?, updated_at = ? WHERE id = ?",
            (assignee, now, incident_id)
        )
        self.conn.execute(
            """INSERT INTO timeline_events (incident_id, event_type, description, actor)
               VALUES (?, 'assigned', ?, 'system')""",
            (incident_id, f"담당자 배정: {assignee}")
        )
        self.conn.commit()

    def close(self):
        self.conn.close()
