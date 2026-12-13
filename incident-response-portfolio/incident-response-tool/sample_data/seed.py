#!/usr/bin/env python3
"""Operation Dark Pipeline 시나리오 샘플 데이터를 생성합니다."""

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

    # ============================================================
    # Operation Dark Pipeline - A사 공급망 웹서버 침해사고
    # 인시던트 ID: INC-2024-0042
    # 위협 그룹: DarkPipeline (금전 목적 동유럽 사이버 범죄)
    # ============================================================

    inc = mgr.create_incident(
        title="Operation Dark Pipeline - A사 공급망 웹서버 침해사고",
        severity="critical",
        category="apt_compromise",
        description=(
            "위협 그룹 DarkPipeline에 의한 A사 공급망 웹서버 침해사고. "
            "SSH 브루트포스로 초기 침투 후 웹셸 설치, 내부 이동을 통해 "
            "DB 서버에서 약 145,000건의 고객 레코드(15MB)를 유출. "
            "MITRE ATT&CK: T1110, T1505.003, T1053.003, T1574.006, "
            "T1021.004, T1078, T1041"
        ),
        assignee="SOC L1",
        source_ip="45.33.32.156",
        affected_assets="web-srv-01(10.0.0.10), db-srv-01(172.16.1.100)",
    )

    # === Phase 1: Reconnaissance (09:00) ===
    tm.add_event(
        inc, "detection",
        "외부 IP 45.33.32.156에서 web-srv-01(10.0.0.10) 대상 포트 스캔 탐지 "
        "(22/TCP, 80/TCP, 443/TCP, 3306/TCP)",
        actor="SIEM",
    )

    # === Phase 2: Initial Access - SSH Brute Force (09:30) ===
    tm.add_event(
        inc, "detection",
        "45.33.32.156에서 SSH(22/TCP) 브루트포스 공격 시작. "
        "30분간 약 5,000회 로그인 시도, deploy 계정 패스워드 탈취 성공",
        actor="SIEM",
    )

    # === Phase 3: Establish Foothold (10:15) ===
    tm.add_event(
        inc, "analysis",
        "deploy 계정으로 SSH 로그인 성공 후 웹셸(shell.php) 업로드 확인. "
        "crontab 백도어 등록, /etc/ld.so.preload 루트킷 설치",
        actor="SIEM",
    )

    # === Phase 4: Lateral Movement (10:45) ===
    tm.add_event(
        inc, "analysis",
        "web-srv-01에서 db-srv-01(172.16.1.100)로 SSH 내부 이동 탐지. "
        "deploy 계정의 sudo 권한으로 MySQL 접근",
        actor="SIEM",
    )

    # === Phase 5: Data Exfiltration (11:30) ===
    tm.add_event(
        inc, "analysis",
        "db-srv-01에서 고객 DB(customer_records) SELECT 쿼리 대량 실행. "
        "약 145,000건(15MB) 데이터를 C2 서버(103.224.182.251)로 유출",
        actor="SIEM",
    )

    # === Phase 6: Detection & Response (12:00~15:00) ===

    # 12:00 - SOC L1 SIEM 알림 확인
    tm.add_event(
        inc, "detection",
        "SOC L1 분석관 SIEM 알림 확인. 다수 critical 알림 집중 발생 인지. "
        "인시던트 티켓 INC-2024-0042 생성 (severity: critical)",
        actor="SOC L1",
    )

    # 12:05 - SOC L2 로그 상관분석
    tm.add_event(
        inc, "analysis",
        "SOC L2 로그 상관분석 시작. auth.log, access.log, syslog 연계 분석으로 "
        "SSH 브루트포스 → 웹셸 → 내부이동 → 데이터유출 공격 체인 재구성",
        actor="SOC L2",
    )

    # 12:10 - TI팀 IOC 조회
    tm.add_event(
        inc, "analysis",
        "TI팀 IOC 조회 수행. 공격 IP(45.33.32.156, 185.220.101.42) 및 "
        "C2 IP(103.224.182.251, 91.219.237.88) DarkPipeline 그룹 매칭 확인",
        actor="TI팀",
    )

    # 12:15 - 네트워크 격리
    tm.add_event(
        inc, "containment",
        "인프라팀 web-srv-01(10.0.0.10) 네트워크 격리 완료. "
        "관리 네트워크 대역만 접근 허용",
        actor="인프라팀",
    )

    # 12:20 - C2 차단
    tm.add_event(
        inc, "containment",
        "C2 IP(103.224.182.251, 91.219.237.88) 및 "
        "공격 IP(45.33.32.156, 185.220.101.42) 방화벽 차단 완료",
        actor="인프라팀",
    )

    # 12:30 - 포렌식 수집
    tm.add_event(
        inc, "eradication",
        "DFIR팀 web-srv-01 메모리 덤프 및 디스크 이미지 수집 완료. "
        "SHA256 해시 무결성 검증 완료",
        actor="DFIR팀",
    )

    # 12:45 - 웹셸 제거
    tm.add_event(
        inc, "eradication",
        "웹셸(shell.php) 제거 완료. 추가 웹셸 존재 여부 스캔: 발견 없음",
        actor="DFIR팀",
    )

    # 12:50 - 백도어/루트킷 제거
    tm.add_event(
        inc, "eradication",
        "crontab 백도어 제거 완료. /etc/ld.so.preload 루트킷 제거 완료. "
        "/tmp, /var/tmp 의심 .so 파일 제거",
        actor="DFIR팀",
    )

    # 13:00 - 패스워드 리셋
    tm.add_event(
        inc, "eradication",
        "전체 시스템 계정 패스워드 강제 리셋 완료. SSH 키 전체 교체",
        actor="보안팀",
    )

    # 13:15 - 계정 비활성화
    tm.add_event(
        inc, "eradication",
        "deploy 계정 비활성화 완료. sudo 권한 재검토: "
        "불필요한 NOPASSWD 설정 제거",
        actor="보안팀",
    )

    # 13:30 - 클린 백업 복원
    tm.add_event(
        inc, "recovery",
        "검증된 클린 백업에서 web-srv-01 웹서버 복원 완료. "
        "백업 무결성 해시 검증 통과",
        actor="인프라팀",
    )

    # 14:00 - 서비스 재개
    tm.add_event(
        inc, "recovery",
        "web-srv-01 서비스 재개 완료. 강화 모니터링 룰 적용: "
        "IOC 기반 실시간 알림, 네트워크 이상 감지 임계값 하향",
        actor="인프라팀",
    )

    # 14:30 - 유출 범위 확인
    tm.add_event(
        inc, "analysis",
        "유출 범위 최종 확인: customer_records 테이블 약 145,000건(15MB). "
        "유출 경로: db-srv-01 → web-srv-01 → C2(103.224.182.251)",
        actor="DFIR팀",
    )

    # 15:00 - 인시던트 리포트 완료
    tm.add_event(
        inc, "recovery",
        "인시던트 리포트 작성 완료. CISO 보고 및 개선사항 도출: "
        "SSH MFA 적용, 네트워크 세그멘테이션 강화, DB 접근통제 강화, DLP 도입",
        actor="DFIR팀",
    )

    # === 플레이북 실행 기록 ===
    exec1 = engine.start_execution(inc, "apt_compromise")

    # Phase 1: Detection
    engine.execute_step(exec1, 0,
        output="SIEM 알림 확인: SSH 브루트포스, 웹셸 접근, 의심 C2 통신 등 다수 critical 알림")
    engine.execute_step(exec1, 1,
        output="인시던트 티켓 INC-2024-0042 생성 (severity: critical, category: apt_compromise)")

    # Phase 2: Analysis
    engine.execute_step(exec1, 2,
        output="공격 체인 재구성: 정찰→SSH브루트포스→거점확보→내부이동→데이터유출")
    engine.execute_step(exec1, 3,
        output="DarkPipeline 그룹 매칭. IOC: 45.33.32.156, 185.220.101.42, 103.224.182.251, 91.219.237.88")
    engine.execute_step(exec1, 4,
        output="영향 범위: web-srv-01, db-srv-01. 유출 추정: 고객 레코드 145K건")

    # Phase 3: Containment
    engine.execute_step(exec1, 5,
        output="web-srv-01(10.0.0.10) 네트워크 격리 완료")
    engine.execute_step(exec1, 6,
        output="C2 IP 4개 및 공격 IP 방화벽 차단 완료")

    # Phase 4: Eradication
    engine.execute_step(exec1, 7,
        output="메모리 덤프(web-srv-01_mem.raw), 디스크 이미지(web-srv-01_disk.img) 수집. SHA256 검증 완료")
    engine.execute_step(exec1, 8,
        output="shell.php 제거 완료. 추가 웹셸 미발견")
    engine.execute_step(exec1, 9,
        output="crontab 백도어, ld.so.preload 루트킷, /tmp/*.so 제거 완료")
    engine.execute_step(exec1, 10,
        output="전체 패스워드 리셋, SSH 키 교체, deploy 계정 비활성화, sudo NOPASSWD 제거")

    # Phase 5: Recovery
    engine.execute_step(exec1, 11,
        output="클린 백업에서 웹서버 복원 완료. 해시 무결성 검증 통과")
    engine.execute_step(exec1, 12,
        output="서비스 재개 완료. IOC 기반 실시간 알림 및 강화 모니터링 적용")

    # Phase 6: Post-Incident
    engine.execute_step(exec1, 13,
        output="유출 범위 확인: 고객 레코드 약 145,000건(15MB)")
    engine.execute_step(exec1, 14,
        output="인시던트 리포트 작성 완료")
    engine.execute_step(exec1, 15,
        output="개선사항 도출: SSH MFA, 네트워크 세그멘테이션, DB 접근통제, DLP 도입")

    # === 인시던트 상태 전이 ===
    mgr.update_status(inc, "investigating")
    mgr.update_status(inc, "containment")
    mgr.update_status(inc, "eradication")
    mgr.update_status(inc, "recovery")
    mgr.update_status(inc, "closed")

    mgr.close()
    print(f"[+] Operation Dark Pipeline 샘플 데이터 생성 완료 (인시던트 #{inc}: INC-2024-0042)")


if __name__ == "__main__":
    db = sys.argv[1] if len(sys.argv) > 1 else None
    seed(db)
