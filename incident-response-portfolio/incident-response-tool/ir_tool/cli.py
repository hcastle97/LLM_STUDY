#!/usr/bin/env python3
"""인시던트 대응 도구 CLI"""

import argparse
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ir_tool.models import IncidentManager
from ir_tool.timeline import TimelineManager
from ir_tool.playbook import PlaybookEngine, list_playbooks
from ir_tool.report import ReportGenerator


def cmd_create(args, mgr):
    incident_id = mgr.create_incident(
        title=args.title,
        severity=args.severity,
        category=args.category,
        description=args.description,
        assignee=args.assignee,
        source_ip=args.source_ip,
        affected_assets=args.affected_assets,
    )
    print(f"[+] 인시던트 생성 완료: INC-{incident_id:04d}")
    print(f"    제목: {args.title}")
    print(f"    심각도: {args.severity}")
    print(f"    카테고리: {args.category}")


def cmd_list(args, mgr):
    incidents = mgr.list_incidents(
        status=args.status, severity=args.severity, category=args.category
    )
    if not incidents:
        print("인시던트가 없습니다.")
        return

    print(f"{'ID':<10} {'심각도':<10} {'상태':<15} {'카테고리':<12} {'담당자':<10} {'제목'}")
    print("-" * 80)
    for inc in incidents:
        print(
            f"INC-{inc['id']:04d}  {inc['severity']:<10} {inc['status']:<15} "
            f"{inc['category']:<12} {inc.get('assignee') or '-':<10} {inc['title']}"
        )


def cmd_show(args, mgr):
    inc = mgr.get_incident(args.id)
    if not inc:
        print(f"[-] 인시던트를 찾을 수 없습니다: {args.id}")
        return

    print(f"=== 인시던트 INC-{inc['id']:04d} ===")
    print(f"  제목:        {inc['title']}")
    print(f"  설명:        {inc.get('description') or '-'}")
    print(f"  심각도:      {inc['severity']}")
    print(f"  상태:        {inc['status']}")
    print(f"  카테고리:    {inc['category']}")
    print(f"  담당자:      {inc.get('assignee') or '미배정'}")
    print(f"  출발지 IP:   {inc.get('source_ip') or '-'}")
    print(f"  영향 자산:   {inc.get('affected_assets') or '-'}")
    print(f"  플레이북:    {inc.get('playbook_id') or '-'}")
    print(f"  생성일시:    {inc['created_at']}")
    print(f"  수정일시:    {inc['updated_at']}")
    print(f"  종료일시:    {inc.get('closed_at') or '-'}")


def cmd_update_status(args, mgr):
    inc = mgr.get_incident(args.id)
    if not inc:
        print(f"[-] 인시던트를 찾을 수 없습니다: {args.id}")
        return
    mgr.update_status(args.id, args.status)
    print(f"[+] INC-{args.id:04d} 상태 변경: {inc['status']} -> {args.status}")


def cmd_assign(args, mgr):
    inc = mgr.get_incident(args.id)
    if not inc:
        print(f"[-] 인시던트를 찾을 수 없습니다: {args.id}")
        return
    mgr.assign(args.id, args.assignee)
    print(f"[+] INC-{args.id:04d} 담당자 배정: {args.assignee}")


def cmd_timeline(args, mgr):
    tm = TimelineManager(mgr.conn)
    if args.add:
        tm.add_event(args.id, args.type or "note", args.add, actor=args.actor or "analyst")
        print(f"[+] 타임라인 이벤트 추가 완료")
    else:
        events = tm.get_timeline(args.id)
        if not events:
            print("타임라인 이벤트가 없습니다.")
            return
        print(f"=== INC-{args.id:04d} 타임라인 ===")
        for e in events:
            print(f"  [{e['timestamp']}] ({e['event_type']}) {e['description']}  - {e['actor']}")


def cmd_playbook_list(args, mgr):
    pbs = list_playbooks()
    if not pbs:
        print("등록된 플레이북이 없습니다.")
        return
    print(f"{'ID':<20} {'이름':<30} {'카테고리':<12} {'단계 수'}")
    print("-" * 70)
    for pb in pbs:
        print(f"{pb['id']:<20} {pb['name']:<30} {pb['category']:<12} {pb['steps_count']}")


def cmd_playbook_show(args, mgr):
    engine = PlaybookEngine(mgr.conn)
    pb = engine.get_playbook_details(args.playbook_id)
    if not pb:
        print(f"[-] 플레이북을 찾을 수 없습니다: {args.playbook_id}")
        return

    print(f"=== 플레이북: {pb['name']} ===")
    print(f"  ID:       {pb['id']}")
    print(f"  카테고리: {pb['category']}")
    print(f"  심각도:   {pb.get('severity', '-')}")
    print(f"  설명:     {pb.get('description', '-')}")
    print()
    for i, step in enumerate(pb.get("steps", [])):
        mode = step.get("mode", "manual")
        print(f"  [{i+1}] {step['name']}  ({mode})")
        if step.get("description"):
            print(f"      {step['description']}")


def cmd_playbook_run(args, mgr):
    engine = PlaybookEngine(mgr.conn)
    inc = mgr.get_incident(args.incident_id)
    if not inc:
        print(f"[-] 인시던트를 찾을 수 없습니다: {args.incident_id}")
        return

    try:
        exec_id = engine.start_execution(args.incident_id, args.playbook_id)
    except ValueError as e:
        print(f"[-] {e}")
        return

    print(f"[+] 플레이북 실행 시작 (실행 ID: {exec_id})")
    status = engine.get_execution_status(exec_id)
    for s in status["steps"]:
        print(f"  [{s['step_index']+1}] {s['step_name']} - {s['status']}")


def cmd_playbook_step(args, mgr):
    engine = PlaybookEngine(mgr.conn)
    status = engine.get_execution_status(args.execution_id)
    if not status:
        print(f"[-] 실행을 찾을 수 없습니다: {args.execution_id}")
        return

    if args.skip:
        engine.skip_step(args.execution_id, args.step, reason=args.output)
        print(f"[+] 단계 {args.step + 1} 건너뜀")
    else:
        engine.execute_step(args.execution_id, args.step, output=args.output)
        print(f"[+] 단계 {args.step + 1} 완료")

    updated = engine.get_execution_status(args.execution_id)
    if updated["execution"]["status"] == "completed":
        print("[+] 플레이북 실행 완료!")


def cmd_playbook_status(args, mgr):
    engine = PlaybookEngine(mgr.conn)
    status = engine.get_execution_status(args.execution_id)
    if not status:
        print(f"[-] 실행을 찾을 수 없습니다: {args.execution_id}")
        return

    ex = status["execution"]
    print(f"=== 플레이북 실행 #{ex['id']} ===")
    print(f"  플레이북:  {ex['playbook_id']}")
    print(f"  상태:      {ex['status']}")
    print(f"  진행:      {ex['current_step']}/{ex['total_steps']}")
    print()

    status_icon = {"completed": "[V]", "skipped": "[-]", "failed": "[X]", "pending": "[ ]", "running": "[>]"}
    for s in status["steps"]:
        icon = status_icon.get(s["status"], "[ ]")
        output = f" -> {s['output']}" if s.get("output") else ""
        print(f"  {icon} {s['step_index']+1}. {s['step_name']}{output}")


def cmd_report(args, mgr):
    gen = ReportGenerator(mgr.conn)
    report = gen.generate(args.id)
    if not report:
        print(f"[-] 인시던트를 찾을 수 없습니다: {args.id}")
        return

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"[+] 리포트 저장 완료: {args.output}")
    else:
        print(report)


def main():
    parser = argparse.ArgumentParser(
        prog="ir-tool",
        description="보안 인시던트 대응 관리 도구",
    )
    parser.add_argument("--db", default=None, help="데이터베이스 파일 경로")
    subparsers = parser.add_subparsers(dest="command", help="명령어")

    # incident create
    p_create = subparsers.add_parser("create", help="인시던트 생성")
    p_create.add_argument("title", help="인시던트 제목")
    p_create.add_argument("-s", "--severity", required=True,
                          choices=["critical", "high", "medium", "low"])
    p_create.add_argument("-c", "--category", required=True,
                          help="카테고리 (brute_force, malware, phishing, ddos 등)")
    p_create.add_argument("-d", "--description", help="설명")
    p_create.add_argument("-a", "--assignee", help="담당자")
    p_create.add_argument("--source-ip", help="출발지 IP")
    p_create.add_argument("--affected-assets", help="영향받은 자산")

    # incident list
    p_list = subparsers.add_parser("list", help="인시던트 목록 조회")
    p_list.add_argument("--status", help="상태 필터")
    p_list.add_argument("--severity", help="심각도 필터")
    p_list.add_argument("--category", help="카테고리 필터")

    # incident show
    p_show = subparsers.add_parser("show", help="인시던트 상세 조회")
    p_show.add_argument("id", type=int, help="인시던트 ID")

    # status update
    p_status = subparsers.add_parser("status", help="인시던트 상태 변경")
    p_status.add_argument("id", type=int, help="인시던트 ID")
    p_status.add_argument("status",
                          choices=["open", "investigating", "containment", "eradication", "recovery", "closed"])

    # assign
    p_assign = subparsers.add_parser("assign", help="담당자 배정")
    p_assign.add_argument("id", type=int, help="인시던트 ID")
    p_assign.add_argument("assignee", help="담당자 이름")

    # timeline
    p_tl = subparsers.add_parser("timeline", help="타임라인 조회/추가")
    p_tl.add_argument("id", type=int, help="인시던트 ID")
    p_tl.add_argument("--add", help="타임라인 이벤트 추가 (설명)")
    p_tl.add_argument("--type", help="이벤트 유형 (기본: note)")
    p_tl.add_argument("--actor", help="수행자 (기본: analyst)")

    # playbook list
    p_pb_list = subparsers.add_parser("playbook-list", help="플레이북 목록")

    # playbook show
    p_pb_show = subparsers.add_parser("playbook-show", help="플레이북 상세")
    p_pb_show.add_argument("playbook_id", help="플레이북 ID")

    # playbook run
    p_pb_run = subparsers.add_parser("playbook-run", help="플레이북 실행")
    p_pb_run.add_argument("incident_id", type=int, help="인시던트 ID")
    p_pb_run.add_argument("playbook_id", help="플레이북 ID")

    # playbook step
    p_pb_step = subparsers.add_parser("playbook-step", help="플레이북 단계 실행/건너뜀")
    p_pb_step.add_argument("execution_id", type=int, help="실행 ID")
    p_pb_step.add_argument("step", type=int, help="단계 인덱스 (0부터)")
    p_pb_step.add_argument("--output", help="실행 결과")
    p_pb_step.add_argument("--skip", action="store_true", help="단계 건너뜀")

    # playbook status
    p_pb_status = subparsers.add_parser("playbook-status", help="플레이북 실행 상태")
    p_pb_status.add_argument("execution_id", type=int, help="실행 ID")

    # report
    p_report = subparsers.add_parser("report", help="인시던트 리포트 생성")
    p_report.add_argument("id", type=int, help="인시던트 ID")
    p_report.add_argument("-o", "--output", help="출력 파일 경로 (.md)")

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        return

    mgr = IncidentManager(args.db)
    try:
        commands = {
            "create": cmd_create,
            "list": cmd_list,
            "show": cmd_show,
            "status": cmd_update_status,
            "assign": cmd_assign,
            "timeline": cmd_timeline,
            "playbook-list": cmd_playbook_list,
            "playbook-show": cmd_playbook_show,
            "playbook-run": cmd_playbook_run,
            "playbook-step": cmd_playbook_step,
            "playbook-status": cmd_playbook_status,
            "report": cmd_report,
        }
        handler = commands.get(args.command)
        if handler:
            handler(args, mgr)
        else:
            parser.print_help()
    finally:
        mgr.close()


if __name__ == "__main__":
    main()
