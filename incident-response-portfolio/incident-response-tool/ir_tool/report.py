from datetime import datetime
from ir_tool.timeline import TimelineManager


class ReportGenerator:
    def __init__(self, conn):
        self.conn = conn
        self.timeline = TimelineManager(conn)

    def generate(self, incident_id):
        incident = self.conn.execute(
            "SELECT * FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone()
        if not incident:
            return None
        incident = dict(incident)

        timeline_events = self.timeline.get_timeline(incident_id)

        executions = self.conn.execute(
            "SELECT * FROM playbook_executions WHERE incident_id = ?", (incident_id,)
        ).fetchall()

        sections = []
        sections.append(self._header(incident))
        sections.append(self._summary(incident))
        sections.append(self._timeline_section(timeline_events))

        for execution in executions:
            sections.append(self._playbook_section(dict(execution)))

        sections.append(self._footer(incident))
        return "\n\n".join(sections)

    def _header(self, incident):
        return f"""# 인시던트 대응 리포트

| 항목 | 내용 |
|------|------|
| **인시던트 ID** | INC-{incident['id']:04d} |
| **제목** | {incident['title']} |
| **심각도** | {incident['severity'].upper()} |
| **카테고리** | {incident['category']} |
| **상태** | {incident['status']} |
| **담당자** | {incident.get('assignee') or '미배정'} |
| **생성일시** | {incident['created_at']} |
| **종료일시** | {incident.get('closed_at') or '진행 중'} |"""

    def _summary(self, incident):
        lines = ["## 인시던트 개요", ""]
        lines.append(incident.get("description") or "설명 없음")

        if incident.get("source_ip"):
            lines.append(f"\n- **출발지 IP**: {incident['source_ip']}")
        if incident.get("affected_assets"):
            lines.append(f"- **영향받은 자산**: {incident['affected_assets']}")

        return "\n".join(lines)

    def _timeline_section(self, events):
        lines = ["## 대응 타임라인", ""]
        lines.append("| 시각 | 유형 | 설명 | 수행자 |")
        lines.append("|------|------|------|--------|")
        for e in events:
            lines.append(f"| {e['timestamp']} | {e['event_type']} | {e['description']} | {e['actor']} |")
        return "\n".join(lines)

    def _playbook_section(self, execution):
        steps = self.conn.execute(
            """SELECT * FROM playbook_step_results WHERE execution_id = ?
               ORDER BY step_index""",
            (execution["id"],)
        ).fetchall()

        status_icon = {"completed": "V", "skipped": "-", "failed": "X", "pending": " ", "running": ">"}

        lines = [f"## 플레이북 실행: {execution['playbook_id']}", ""]
        lines.append(f"- **상태**: {execution['status']}")
        lines.append(f"- **시작**: {execution['started_at']}")
        lines.append(f"- **종료**: {execution.get('completed_at') or '진행 중'}")
        lines.append("")
        lines.append("| # | 단계 | 상태 | 결과 |")
        lines.append("|---|------|------|------|")
        for s in steps:
            s = dict(s)
            icon = status_icon.get(s["status"], " ")
            lines.append(f"| {s['step_index']+1} | {s['step_name']} | [{icon}] {s['status']} | {s.get('output') or ''} |")

        return "\n".join(lines)

    def _footer(self, incident):
        now = datetime.now().isoformat(sep=" ", timespec="seconds")
        return f"""## 비고

---
*리포트 생성일시: {now}*
*인시던트 대응 도구 v1.0에 의해 자동 생성*"""
