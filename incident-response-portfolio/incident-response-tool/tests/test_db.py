import unittest
import tempfile
import os
from ir_tool.db import init_db, get_connection


class TestDatabase(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.conn = init_db(self.db_path)

    def tearDown(self):
        self.conn.close()
        os.close(self.db_fd)
        os.unlink(self.db_path)

    def test_tables_created(self):
        tables = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()
        names = [t["name"] for t in tables]
        self.assertIn("incidents", names)
        self.assertIn("timeline_events", names)
        self.assertIn("playbook_executions", names)
        self.assertIn("playbook_step_results", names)

    def test_incident_insert(self):
        self.conn.execute(
            """INSERT INTO incidents (title, severity, category)
               VALUES ('Test', 'high', 'malware')"""
        )
        self.conn.commit()
        row = self.conn.execute("SELECT * FROM incidents WHERE id = 1").fetchone()
        self.assertEqual(row["title"], "Test")
        self.assertEqual(row["status"], "open")

    def test_severity_constraint(self):
        with self.assertRaises(Exception):
            self.conn.execute(
                """INSERT INTO incidents (title, severity, category)
                   VALUES ('Bad', 'invalid', 'test')"""
            )

    def test_status_constraint(self):
        self.conn.execute(
            """INSERT INTO incidents (title, severity, category)
               VALUES ('Test', 'low', 'test')"""
        )
        self.conn.commit()
        with self.assertRaises(Exception):
            self.conn.execute(
                "UPDATE incidents SET status = 'invalid' WHERE id = 1"
            )

    def test_foreign_key_enforcement(self):
        with self.assertRaises(Exception):
            self.conn.execute(
                """INSERT INTO timeline_events (incident_id, event_type, description)
                   VALUES (999, 'test', 'test')"""
            )


if __name__ == "__main__":
    unittest.main()
