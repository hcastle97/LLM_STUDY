#!/usr/bin/env python3
"""샘플 인시던트 데이터를 생성합니다."""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ir_tool.models import IncidentManager
from ir_tool.timeline import TimelineManager
from ir_tool.playbook import PlaybookEngine


def seed(db_path=None):
    mgr = IncidentManager(db_path)
    tm = TimelineManager(mgr.conn)
    engine = PlaybookEngine(mgr.conn)

    # 인시던트 1: SSH 브루트포스
    inc1 = mgr.create_incident(
        title="SSH 브루트포스 공격 탐지",
        severity="high",
        category="brute_force",
        description="외부 IP 203.0.113.50에서 SSH 서비스(22/TCP)에 대한 대량 로그인 시도 탐지. "
                    "30분간 약 5,000회의 실패한 로그인 시도 확인.",
        assignee="김보안",
        source_ip="203.0.113.50",
        affected_assets="web-server-01, web-server-02",
    )
    tm.add_event(inc1, "detection", "SIEM에서 SSH 브루트포스 알람 발생", actor="SIEM")
    tm.add_event(inc1, "analysis", "auth.log 분석 결과 203.0.113.50에서 5,247회 로그인 시도 확인", actor="김보안")
    tm.add_event(inc1, "containment", "방화벽에서 203.0.113.50 차단 완료", actor="김보안")

    exec1 = engine.start_execution(inc1, "brute_force")
    engine.execute_step(exec1, 0, output="203.0.113.50 - 5,247회 시도")
    engine.execute_step(exec1, 1, output="대상 계정: root(3,100), admin(1,200), ubuntu(947)")
    engine.execute_step(exec1, 2, output="침해된 계정 없음 확인")
    engine.execute_step(exec1, 3, output="iptables -A INPUT -s 203.0.113.50 -j DROP 적용")

    mgr.update_status(inc1, "investigating")
    mgr.update_status(inc1, "containment")

    # 인시던트 2: 말웨어 감염
    inc2 = mgr.create_incident(
        title="엔드포인트 말웨어 감염 - Emotet",
        severity="critical",
        category="malware",
        description="EDR에서 마케팅팀 PC(10.0.1.55)에서 Emotet 트로이목마 탐지. "
                    "C2 서버(198.51.100.77)와의 통신 확인.",
        assignee="이분석",
        source_ip="198.51.100.77",
        affected_assets="MKT-PC-055",
    )
    tm.add_event(inc2, "detection", "EDR 알람: Emotet 트로이목마 탐지 (MKT-PC-055)", actor="EDR")
    tm.add_event(inc2, "analysis", "C2 통신 확인: 198.51.100.77:443", actor="이분석")
    tm.add_event(inc2, "containment", "MKT-PC-055 네트워크 격리 완료", actor="이분석")
    tm.add_event(inc2, "analysis", "말웨어 샘플 수집 완료 (SHA256: a1b2c3...)", actor="이분석")

    exec2 = engine.start_execution(inc2, "malware")
    engine.execute_step(exec2, 0, output="감염 호스트: MKT-PC-055 (10.0.1.55)")
    engine.execute_step(exec2, 1, output="네트워크 격리 완료")
    engine.execute_step(exec2, 2, output="C2: 198.51.100.77:443 (HTTPS)")

    mgr.update_status(inc2, "investigating")
    mgr.update_status(inc2, "containment")

    # 인시던트 3: 피싱 (종료)
    inc3 = mgr.create_incident(
        title="CEO 사칭 피싱 메일 캠페인",
        severity="medium",
        category="phishing",
        description="CEO를 사칭한 피싱 메일이 전사적으로 배포됨. "
                    "Office 365 자격증명 탈취 시도 확인.",
        assignee="박관제",
        affected_assets="전사 이메일 사용자 (약 200명)",
    )
    tm.add_event(inc3, "detection", "사용자 신고: CEO 사칭 피싱 메일 수신", actor="사용자")
    tm.add_event(inc3, "analysis", "피싱 URL 분석: hxxps://fake-login.example[.]com", actor="박관제")
    tm.add_event(inc3, "analysis", "동일 메일 수신자 23명 확인", actor="박관제")
    tm.add_event(inc3, "containment", "메일 서버에서 해당 메일 일괄 삭제", actor="박관제")
    tm.add_event(inc3, "eradication", "피싱 URL 클릭 사용자 5명 비밀번호 초기화", actor="박관제")
    tm.add_event(inc3, "recovery", "발신 도메인 차단 및 전사 보안 교육 공지 발송", actor="박관제")

    exec3 = engine.start_execution(inc3, "phishing")
    for i in range(8):
        engine.execute_step(exec3, i, output="완료")

    mgr.update_status(inc3, "investigating")
    mgr.update_status(inc3, "containment")
    mgr.update_status(inc3, "eradication")
    mgr.update_status(inc3, "recovery")
    mgr.update_status(inc3, "closed")

    # 인시던트 4: DDoS (open)
    inc4 = mgr.create_incident(
        title="웹 서비스 DDoS 공격",
        severity="critical",
        category="ddos",
        description="메인 웹 서비스(www.example.com)에 대한 HTTP Flood DDoS 공격 탐지. "
                    "평시 대비 트래픽 약 50배 증가.",
        source_ip="다수 (봇넷 추정)",
        affected_assets="www.example.com (LB-01, WEB-01~04)",
    )
    tm.add_event(inc4, "detection", "네트워크 모니터링: 비정상 트래픽 급증 탐지", actor="NOC")

    mgr.close()
    print(f"[+] 샘플 데이터 생성 완료 (인시던트 {inc1}~{inc4})")


if __name__ == "__main__":
    db = sys.argv[1] if len(sys.argv) > 1 else None
    seed(db)
