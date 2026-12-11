from ir_tool.db import get_connection


class TimelineManager:
    def __init__(self, conn):
        self.conn = conn

    def add_event(self, incident_id, event_type, description, actor="analyst", details=None):
        self.conn.execute(
            """INSERT INTO timeline_events (incident_id, event_type, description, actor, details)
               VALUES (?, ?, ?, ?, ?)""",
            (incident_id, event_type, description, actor, details)
        )
        self.conn.commit()

    def get_timeline(self, incident_id):
        rows = self.conn.execute(
            """SELECT * FROM timeline_events WHERE incident_id = ?
               ORDER BY timestamp ASC""",
            (incident_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def get_timeline_summary(self, incident_id):
        events = self.get_timeline(incident_id)
        lines = []
        for e in events:
            lines.append(f"[{e['timestamp']}] ({e['event_type']}) {e['description']} - by {e['actor']}")
        return "\n".join(lines)
