import unittest
import tempfile
import os
from ir_tool.models import IncidentManager
from ir_tool.timeline import TimelineManager
from ir_tool.playbook import PlaybookEngine
from ir_tool.report import ReportGenerator


PLAYBOOK_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "playbooks")


class TestReport(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.mgr = IncidentManager(self.db_path)
        self.gen = ReportGenerator(self.mgr.conn)

    def tearDown(self):
        self.mgr.close()
        os.close(self.db_fd)
        os.unlink(self.db_path)

    def test_generate_basic_report(self):
        inc_id = self.mgr.create_incident(
            title="Test Incident",
            severity="high",
            category="malware",
            description="Test description",
            assignee="analyst",
        )
        report = self.gen.generate(inc_id)
        self.assertIn("인시던트 대응 리포트", report)
        self.assertIn("Test Incident", report)
        self.assertIn("HIGH", report)
        self.assertIn("대응 타임라인", report)

    def test_report_with_playbook(self):
        inc_id = self.mgr.create_incident(title="Test", severity="high", category="brute_force")
        engine = PlaybookEngine(self.mgr.conn, playbook_dir=PLAYBOOK_DIR)
        exec_id = engine.start_execution(inc_id, "brute_force")
        engine.execute_step(exec_id, 0, output="Done")

        report = self.gen.generate(inc_id)
        self.assertIn("플레이북 실행", report)
        self.assertIn("brute_force", report)

    def test_report_nonexistent(self):
        self.assertIsNone(self.gen.generate(999))

    def test_report_has_all_sections(self):
        inc_id = self.mgr.create_incident(
            title="Full Test",
            severity="critical",
            category="ddos",
            description="DDoS attack",
            source_ip="10.0.0.1",
            affected_assets="web-01",
        )
        report = self.gen.generate(inc_id)
        self.assertIn("인시던트 개요", report)
        self.assertIn("대응 타임라인", report)
        self.assertIn("출발지 IP", report)
        self.assertIn("영향받은 자산", report)
        self.assertIn("리포트 생성일시", report)


if __name__ == "__main__":
    unittest.main()
