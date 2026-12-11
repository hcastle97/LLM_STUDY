import unittest
import tempfile
import os
from ir_tool.models import IncidentManager
from ir_tool.playbook import PlaybookEngine, load_playbook, list_playbooks


PLAYBOOK_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "playbooks")


class TestPlaybook(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.mgr = IncidentManager(self.db_path)
        self.engine = PlaybookEngine(self.mgr.conn, playbook_dir=PLAYBOOK_DIR)

    def tearDown(self):
        self.mgr.close()
        os.close(self.db_fd)
        os.unlink(self.db_path)

    def test_load_playbook(self):
        pb = load_playbook("brute_force", PLAYBOOK_DIR)
        self.assertIsNotNone(pb)
        self.assertEqual(pb["id"], "brute_force")
        self.assertGreater(len(pb["steps"]), 0)

    def test_load_nonexistent(self):
        self.assertIsNone(load_playbook("nonexistent", PLAYBOOK_DIR))

    def test_list_playbooks(self):
        pbs = list_playbooks(PLAYBOOK_DIR)
        self.assertGreaterEqual(len(pbs), 4)
        ids = [p["id"] for p in pbs]
        self.assertIn("brute_force", ids)
        self.assertIn("malware", ids)
        self.assertIn("phishing", ids)
        self.assertIn("ddos", ids)

    def test_start_execution(self):
        inc_id = self.mgr.create_incident(title="Test", severity="high", category="brute_force")
        exec_id = self.engine.start_execution(inc_id, "brute_force")
        self.assertIsNotNone(exec_id)

        status = self.engine.get_execution_status(exec_id)
        self.assertEqual(status["execution"]["status"], "running")
        self.assertEqual(status["execution"]["current_step"], 0)
        self.assertEqual(len(status["steps"]), 7)

    def test_execute_step(self):
        inc_id = self.mgr.create_incident(title="Test", severity="high", category="brute_force")
        exec_id = self.engine.start_execution(inc_id, "brute_force")

        self.engine.execute_step(exec_id, 0, output="IP identified")
        status = self.engine.get_execution_status(exec_id)
        self.assertEqual(status["steps"][0]["status"], "completed")
        self.assertEqual(status["execution"]["current_step"], 1)

    def test_skip_step(self):
        inc_id = self.mgr.create_incident(title="Test", severity="high", category="brute_force")
        exec_id = self.engine.start_execution(inc_id, "brute_force")

        self.engine.skip_step(exec_id, 0, reason="N/A")
        status = self.engine.get_execution_status(exec_id)
        self.assertEqual(status["steps"][0]["status"], "skipped")

    def test_execution_completes(self):
        inc_id = self.mgr.create_incident(title="Test", severity="medium", category="phishing")
        exec_id = self.engine.start_execution(inc_id, "phishing")

        pb = load_playbook("phishing", PLAYBOOK_DIR)
        for i in range(len(pb["steps"])):
            self.engine.execute_step(exec_id, i, output="Done")

        status = self.engine.get_execution_status(exec_id)
        self.assertEqual(status["execution"]["status"], "completed")

    def test_invalid_playbook(self):
        inc_id = self.mgr.create_incident(title="Test", severity="low", category="test")
        with self.assertRaises(ValueError):
            self.engine.start_execution(inc_id, "nonexistent")


if __name__ == "__main__":
    unittest.main()
