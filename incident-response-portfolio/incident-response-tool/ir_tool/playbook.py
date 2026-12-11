import os
import yaml
from datetime import datetime


PLAYBOOK_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "playbooks")


def load_playbook(playbook_id, playbook_dir=None):
    directory = playbook_dir or PLAYBOOK_DIR
    path = os.path.join(directory, f"{playbook_id}.yaml")
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def list_playbooks(playbook_dir=None):
    directory = playbook_dir or PLAYBOOK_DIR
    playbooks = []
    if not os.path.isdir(directory):
        return playbooks
    for fname in sorted(os.listdir(directory)):
        if fname.endswith(".yaml"):
            pb = load_playbook(fname.replace(".yaml", ""), directory)
            if pb:
                playbooks.append({
                    "id": pb.get("id", fname.replace(".yaml", "")),
                    "name": pb.get("name", ""),
                    "category": pb.get("category", ""),
                    "severity": pb.get("severity", ""),
                    "steps_count": len(pb.get("steps", [])),
                })
    return playbooks


class PlaybookEngine:
    def __init__(self, conn, playbook_dir=None):
        self.conn = conn
        self.playbook_dir = playbook_dir

    def start_execution(self, incident_id, playbook_id):
        pb = load_playbook(playbook_id, self.playbook_dir)
        if not pb:
            raise ValueError(f"플레이북을 찾을 수 없습니다: {playbook_id}")

        steps = pb.get("steps", [])
        cursor = self.conn.execute(
            """INSERT INTO playbook_executions (incident_id, playbook_id, total_steps)
               VALUES (?, ?, ?)""",
            (incident_id, playbook_id, len(steps))
        )
        execution_id = cursor.lastrowid

        for i, step in enumerate(steps):
            self.conn.execute(
                """INSERT INTO playbook_step_results (execution_id, step_index, step_name, status)
                   VALUES (?, ?, ?, 'pending')""",
                (execution_id, i, step.get("name", f"Step {i+1}"))
            )

        self.conn.execute(
            "UPDATE incidents SET playbook_id = ?, updated_at = datetime('now') WHERE id = ?",
            (playbook_id, incident_id)
        )

        self.conn.execute(
            """INSERT INTO timeline_events (incident_id, event_type, description, actor)
               VALUES (?, 'playbook_started', ?, 'system')""",
            (incident_id, f"플레이북 실행 시작: {pb.get('name', playbook_id)}")
        )
        self.conn.commit()
        return execution_id

    def execute_step(self, execution_id, step_index, output=None):
        now = datetime.now().isoformat(sep=" ", timespec="seconds")

        self.conn.execute(
            """UPDATE playbook_step_results
               SET status = 'completed', output = ?, started_at = ?, completed_at = ?
               WHERE execution_id = ? AND step_index = ?""",
            (output or "완료", now, now, execution_id, step_index)
        )

        self.conn.execute(
            "UPDATE playbook_executions SET current_step = ? WHERE id = ?",
            (step_index + 1, execution_id)
        )

        exec_row = self.conn.execute(
            "SELECT * FROM playbook_executions WHERE id = ?", (execution_id,)
        ).fetchone()

        if exec_row and (step_index + 1) >= exec_row["total_steps"]:
            self.conn.execute(
                """UPDATE playbook_executions
                   SET status = 'completed', completed_at = ? WHERE id = ?""",
                (now, execution_id)
            )

        step_row = self.conn.execute(
            "SELECT step_name FROM playbook_step_results WHERE execution_id = ? AND step_index = ?",
            (execution_id, step_index)
        ).fetchone()

        if exec_row:
            self.conn.execute(
                """INSERT INTO timeline_events (incident_id, event_type, description, actor)
                   VALUES (?, 'step_completed', ?, 'system')""",
                (exec_row["incident_id"],
                 f"플레이북 단계 완료: {step_row['step_name'] if step_row else step_index}")
            )

        self.conn.commit()

    def skip_step(self, execution_id, step_index, reason=None):
        now = datetime.now().isoformat(sep=" ", timespec="seconds")
        self.conn.execute(
            """UPDATE playbook_step_results
               SET status = 'skipped', output = ?, completed_at = ?
               WHERE execution_id = ? AND step_index = ?""",
            (reason or "건너뜀", now, execution_id, step_index)
        )
        self.conn.execute(
            "UPDATE playbook_executions SET current_step = ? WHERE id = ?",
            (step_index + 1, execution_id)
        )
        self.conn.commit()

    def get_execution_status(self, execution_id):
        execution = self.conn.execute(
            "SELECT * FROM playbook_executions WHERE id = ?", (execution_id,)
        ).fetchone()
        if not execution:
            return None

        steps = self.conn.execute(
            """SELECT * FROM playbook_step_results WHERE execution_id = ?
               ORDER BY step_index""",
            (execution_id,)
        ).fetchall()

        return {
            "execution": dict(execution),
            "steps": [dict(s) for s in steps],
        }

    def get_playbook_details(self, playbook_id):
        return load_playbook(playbook_id, self.playbook_dir)
