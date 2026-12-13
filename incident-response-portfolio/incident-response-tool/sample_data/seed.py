#!/usr/bin/env python3
"""3CX 공급망 공격 시나리오 기반 샘플 인시던트 데이터를 생성합니다."""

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

    # ================================================================
    # 인시던트 1: 3CX 공급망 공격 (INC-2023-0329)
    # ================================================================
    inc1 = mgr.create_incident(
        title="3CX 공급망 공격 - DLL 사이드로딩 탐지 (INC-2023-0329)",
        severity="critical",
        category="supply_chain_attack",
        description=(
            "CrowdStrike Falcon EDR이 DESKTOP-SEC042(172.16.10.42)에서 "
            "3CXDesktopApp.exe가 로드한 ffmpeg.dll의 비정상 행위를 탐지. "
            "DLL 사이드로딩을 통한 암호화 페이로드(d3dcompiler_47.dll) 로딩 후 "
            "GitHub ICO 파일에서 C2 주소를 추출하여 VEILEDSIGNAL 백도어 실행. "
            "북한 Lazarus 그룹(UNC4736/LABYRINTH CHOLLIMA)의 공급망 공격으로 확인. "
            "MITRE ATT&CK Campaign C0057."
        ),
        assignee="김보안",
        source_ip="akamaicontainer.com (C2)",
        affected_assets=(
            "DESKTOP-SEC042 (172.16.10.42), DESKTOP-SEC015 (172.16.10.15), "
            "DESKTOP-SEC023 (172.16.10.23), DESKTOP-SEC031 (172.16.10.31), "
            "DESKTOP-SEC038 (172.16.10.38), DESKTOP-SEC044 (172.16.10.44), "
            "DESKTOP-SEC051 (172.16.10.51), DESKTOP-SEC059 (172.16.10.59), "
            "DESKTOP-SEC063 (172.16.10.63), DESKTOP-SEC070 (172.16.10.70), "
            "DESKTOP-SEC078 (172.16.10.78), DESKTOP-SEC085 (172.16.10.85)"
        ),
    )

    # --- 타임라인: 대응 활동 ---

    # 10:30 - EDR 탐지
    tm.add_event(
        inc1, "detection",
        "CrowdStrike Falcon EDR이 DESKTOP-SEC042에서 ffmpeg.dll 비정상 행위 탐지. "
        "3CXDesktopApp.exe → ffmpeg.dll DLL 사이드로딩 패턴 확인.",
        actor="EDR (CrowdStrike Falcon)"
    )

    # 10:35 - SOC L1 확인
    tm.add_event(
        inc1, "detection",
        "SOC L1 분석관 알림 확인. 인시던트 INC-2023-0329 생성 (severity: critical). "
        "SOC L2에 에스컬레이션.",
        actor="SOC L1 (박관제)"
    )

    # 10:40 - SOC L2 분석 시작
    tm.add_event(
        inc1, "analysis",
        "SOC L2 분석 시작. 프로세스 트리 분석 결과 3CXDesktopApp.exe가 "
        "ffmpeg.dll을 사이드로딩하여 d3dcompiler_47.dll 내 암호화 페이로드를 "
        "복호화하는 DLL 사이드로딩 패턴 확인.",
        actor="SOC L2 (김보안)"
    )

    # 10:50 - TI팀 IOC 조회
    tm.add_event(
        inc1, "analysis",
        "TI팀 IOC 조회 결과: ffmpeg.dll 해시(SHA256: 7986bbaee8940da11ce089383521ab420c443ab7b15ed42aed91fd31ce833896)가 "
        "3CX 공급망 공격 IOC와 매칭. CrowdStrike, SentinelOne 보고서 확인. "
        "위협 행위자: Lazarus Group (UNC4736 / LABYRINTH CHOLLIMA, 북한).",
        actor="TI팀 (이인텔)"
    )

    # 11:00 - CISO 보고
    tm.add_event(
        inc1, "analysis",
        "CISO 긴급 보고. 전사 3CX Desktop App 사용 현황 파악 결과 "
        "12대 PC에 감염 버전(18.12.407/18.12.416) 설치 확인. "
        "전사 긴급 대응 체계 가동.",
        actor="CISO (최보안)"
    )

    # 11:15 - 감염 PC 네트워크 격리
    tm.add_event(
        inc1, "containment",
        "감염 PC 12대 네트워크 격리 완료. NAC 정책을 통해 "
        "해당 MAC 주소의 네트워크 접근 차단. 격리 VLAN으로 이동. "
        "격리 대상: DESKTOP-SEC042 외 11대.",
        actor="인프라팀 (정네트워크)"
    )

    # 11:30 - C2 도메인 차단
    tm.add_event(
        inc1, "containment",
        "C2 도메인 21개 방화벽/DNS 차단 완료. "
        "주요 차단 도메인: akamaicontainer.com, azuredeploystore.com, "
        "msstorageazure.com, msstorageboxes.com, officeaddons.com, "
        "officestoragebox.com, pbaborede.com, visualstudiofactory.com 등. "
        "FW-01(10.0.0.1)에 차단 룰 적용, DNS 싱크홀 설정.",
        actor="인프라팀 (정네트워크)"
    )

    # 11:45 - 3CX 앱 강제 제거
    tm.add_event(
        inc1, "containment",
        "3CX Desktop App 전사 강제 제거 완료. SCCM을 통해 "
        "제거 패키지 배포. 감염 버전(18.12.407, 18.12.416) 대상. "
        "전사 모든 엔드포인트에서 3CX 프로세스 종료 및 프로그램 제거.",
        actor="인프라팀 (정네트워크)"
    )

    # 12:00 - 포렌식 이미지 수집
    tm.add_event(
        inc1, "eradication",
        "감염 PC 12대 포렌식 이미지 수집 시작. "
        "DESKTOP-SEC042(최초 탐지 PC) 메모리 덤프 및 디스크 이미지 우선 수집. "
        "FTK Imager를 통한 E01 포맷 이미징. 해시값 기록.",
        actor="DFIR팀 (한포렌식)"
    )

    # 12:30 - 자격증명 유출 확인
    tm.add_event(
        inc1, "eradication",
        "브라우저 자격증명 유출 여부 확인. VEILEDSIGNAL 백도어가 "
        "Chrome/Edge 저장 비밀번호 접근 가능성 분석. "
        "감염 PC 사용자 12명의 브라우저 프로파일 분석 결과 "
        "자격증명 유출 가능성 확인.",
        actor="DFIR팀 (한포렌식)"
    )

    # 13:00 - 전사 패스워드 리셋
    tm.add_event(
        inc1, "eradication",
        "전사 패스워드 리셋 시행. 감염 PC 사용자 12명 AD 비밀번호 즉시 리셋. "
        "MFA 토큰 재발급. VPN 세션 토큰 무효화. "
        "감염 PC에서 접근한 모든 서비스의 세션 강제 만료.",
        actor="보안팀 (박보안)"
    )

    # 13:30 - AD 로그 감사
    tm.add_event(
        inc1, "eradication",
        "AD 로그 감사 완료. DC-01(172.16.0.10) 이벤트 로그 분석 결과 "
        "비인가 로그온 시도 없음 확인. 감염 PC에서 FILE-01(172.16.0.20)으로의 "
        "횡적 이동 시도 흔적 없음. 서비스 계정 무결성 확인.",
        actor="보안팀 (박보안)"
    )

    # 14:00 - 클린 이미지 재설치
    tm.add_event(
        inc1, "recovery",
        "감염 PC 12대 클린 이미지 재설치 시작. "
        "골든 이미지(2023.03 패치 적용)로 OS 재설치. "
        "3CX를 제외한 필수 업무 소프트웨어 설치.",
        actor="인프라팀 (정네트워크)"
    )

    # 14:30 - 대체 솔루션 검토
    tm.add_event(
        inc1, "recovery",
        "3CX 대체 솔루션 검토. 임시 대안으로 Microsoft Teams 전사 배포 결정. "
        "3CX 벤더의 클린 빌드 릴리스 및 보안 감사 완료까지 사용 보류.",
        actor="인프라팀 (정네트워크)"
    )

    # 15:00 - 인시던트 리포트
    tm.add_event(
        inc1, "post_incident",
        "인시던트 리포트 작성 완료. 타임라인, 영향 범위(12대 PC), "
        "대응 조치, 근본 원인 분석(3CX 빌드 서버 침해를 통한 공급망 공격), "
        "MITRE ATT&CK 매핑(C0057) 포함. CISO 최종 승인.",
        actor="DFIR팀 (한포렌식)"
    )

    # 15:30 - KISA 신고
    tm.add_event(
        inc1, "post_incident",
        "KISA(한국인터넷진흥원) 침해사고 신고 완료. "
        "정보통신망법 제48조의3에 따른 의무 신고 이행. "
        "신고 접수번호 발급. 추가 조사 협조 요청 대기.",
        actor="CISO (최보안)"
    )

    # --- 플레이북 실행 ---
    exec1 = engine.start_execution(inc1, "supply_chain_attack")

    # Detection phase
    engine.execute_step(exec1, 0,
        output="EDR 알림 확인: DESKTOP-SEC042에서 3CXDesktopApp.exe → ffmpeg.dll 사이드로딩 탐지")
    engine.execute_step(exec1, 1,
        output="IOC 매칭: ffmpeg.dll SHA256 해시가 3CX 공급망 공격 IOC와 일치 (Lazarus Group)")

    # Analysis phase
    engine.execute_step(exec1, 2,
        output="DLL 사이드로딩 체인: ffmpeg.dll → d3dcompiler_47.dll(암호화 페이로드) → GitHub ICO → C2 → VEILEDSIGNAL")
    engine.execute_step(exec1, 3,
        output="감염 범위: 3CX Desktop App v18.12.407/416 설치 PC 12대 확인")
    engine.execute_step(exec1, 4,
        output="C2 도메인 21개 식별: akamaicontainer.com, azuredeploystore.com 등")
    engine.execute_step(exec1, 5,
        output="MITRE ATT&CK 매핑: C0057, T1195.002, T1574.002, T1573.002, T1071.001")

    # Containment phase
    engine.execute_step(exec1, 6,
        output="감염 PC 12대 NAC 격리 완료")
    engine.execute_step(exec1, 7,
        output="C2 도메인 21개 FW/DNS 차단 완료")
    engine.execute_step(exec1, 8,
        output="3CX Desktop App 전사 SCCM 강제 제거 완료")

    # Eradication phase
    engine.execute_step(exec1, 9,
        output="포렌식 이미지 12대 수집 완료 (E01 포맷, SHA256 해시 기록)")
    engine.execute_step(exec1, 10,
        output="악성 DLL 파일 제거: ffmpeg.dll, d3dcompiler_47.dll")
    engine.execute_step(exec1, 11,
        output="감염 PC 사용자 12명 비밀번호 리셋, MFA 재발급, 세션 무효화 완료")
    engine.execute_step(exec1, 12,
        output="AD 감사 완료: 비인가 접근 없음, 횡적 이동 흔적 없음")

    # Recovery phase
    engine.execute_step(exec1, 13,
        output="감염 PC 12대 클린 이미지 재설치 완료")
    engine.execute_step(exec1, 14,
        output="대체 솔루션(Microsoft Teams) 전사 배포 완료")
    engine.execute_step(exec1, 15,
        output="EDR 탐지 정책 강화, 커스텀 IOC 룰 추가, 30일 집중 모니터링 적용")

    # Post-incident phase
    engine.execute_step(exec1, 16,
        output="인시던트 리포트 작성 완료 (CISO 승인)")
    engine.execute_step(exec1, 17,
        output="KISA 침해사고 신고 완료")
    engine.execute_step(exec1, 18,
        output="교훈: 공급망 보안 정책 수립, SBOM 도입, 서드파티 SW 보안 평가 프로세스 적용")

    # 상태 흐름
    mgr.update_status(inc1, "investigating")
    mgr.update_status(inc1, "containment")
    mgr.update_status(inc1, "eradication")
    mgr.update_status(inc1, "recovery")
    mgr.update_status(inc1, "closed")

    # ================================================================
    # 인시던트 2: SSH 브루트포스 (기존 유지)
    # ================================================================
    inc2 = mgr.create_incident(
        title="SSH 브루트포스 공격 탐지",
        severity="high",
        category="brute_force",
        description="외부 IP 203.0.113.50에서 SSH 서비스(22/TCP)에 대한 대량 로그인 시도 탐지. "
                    "30분간 약 5,000회의 실패한 로그인 시도 확인.",
        assignee="김보안",
        source_ip="203.0.113.50",
        affected_assets="web-server-01, web-server-02",
    )
    tm.add_event(inc2, "detection", "SIEM에서 SSH 브루트포스 알람 발생", actor="SIEM")
    tm.add_event(inc2, "analysis", "auth.log 분석 결과 203.0.113.50에서 5,247회 로그인 시도 확인", actor="김보안")
    tm.add_event(inc2, "containment", "방화벽에서 203.0.113.50 차단 완료", actor="김보안")

    exec2 = engine.start_execution(inc2, "brute_force")
    engine.execute_step(exec2, 0, output="203.0.113.50 - 5,247회 시도")
    engine.execute_step(exec2, 1, output="대상 계정: root(3,100), admin(1,200), ubuntu(947)")
    engine.execute_step(exec2, 2, output="침해된 계정 없음 확인")
    engine.execute_step(exec2, 3, output="iptables -A INPUT -s 203.0.113.50 -j DROP 적용")

    mgr.update_status(inc2, "investigating")
    mgr.update_status(inc2, "containment")

    # ================================================================
    # 인시던트 3: 말웨어 감염 (기존 유지)
    # ================================================================
    inc3 = mgr.create_incident(
        title="엔드포인트 말웨어 감염 - Emotet",
        severity="critical",
        category="malware",
        description="EDR에서 마케팅팀 PC(10.0.1.55)에서 Emotet 트로이목마 탐지. "
                    "C2 서버(198.51.100.77)와의 통신 확인.",
        assignee="이분석",
        source_ip="198.51.100.77",
        affected_assets="MKT-PC-055",
    )
    tm.add_event(inc3, "detection", "EDR 알람: Emotet 트로이목마 탐지 (MKT-PC-055)", actor="EDR")
    tm.add_event(inc3, "analysis", "C2 통신 확인: 198.51.100.77:443", actor="이분석")
    tm.add_event(inc3, "containment", "MKT-PC-055 네트워크 격리 완료", actor="이분석")
    tm.add_event(inc3, "analysis", "말웨어 샘플 수집 완료 (SHA256: a1b2c3...)", actor="이분석")

    exec3 = engine.start_execution(inc3, "malware")
    engine.execute_step(exec3, 0, output="감염 호스트: MKT-PC-055 (10.0.1.55)")
    engine.execute_step(exec3, 1, output="네트워크 격리 완료")
    engine.execute_step(exec3, 2, output="C2: 198.51.100.77:443 (HTTPS)")

    mgr.update_status(inc3, "investigating")
    mgr.update_status(inc3, "containment")

    # ================================================================
    # 인시던트 4: 피싱 (종료 - 기존 유지)
    # ================================================================
    inc4 = mgr.create_incident(
        title="CEO 사칭 피싱 메일 캠페인",
        severity="medium",
        category="phishing",
        description="CEO를 사칭한 피싱 메일이 전사적으로 배포됨. "
                    "Office 365 자격증명 탈취 시도 확인.",
        assignee="박관제",
        affected_assets="전사 이메일 사용자 (약 200명)",
    )
    tm.add_event(inc4, "detection", "사용자 신고: CEO 사칭 피싱 메일 수신", actor="사용자")
    tm.add_event(inc4, "analysis", "피싱 URL 분석: hxxps://fake-login.example[.]com", actor="박관제")
    tm.add_event(inc4, "analysis", "동일 메일 수신자 23명 확인", actor="박관제")
    tm.add_event(inc4, "containment", "메일 서버에서 해당 메일 일괄 삭제", actor="박관제")
    tm.add_event(inc4, "eradication", "피싱 URL 클릭 사용자 5명 비밀번호 초기화", actor="박관제")
    tm.add_event(inc4, "recovery", "발신 도메인 차단 및 전사 보안 교육 공지 발송", actor="박관제")

    exec4 = engine.start_execution(inc4, "phishing")
    for i in range(8):
        engine.execute_step(exec4, i, output="완료")

    mgr.update_status(inc4, "investigating")
    mgr.update_status(inc4, "containment")
    mgr.update_status(inc4, "eradication")
    mgr.update_status(inc4, "recovery")
    mgr.update_status(inc4, "closed")

    # ================================================================
    # 인시던트 5: DDoS (open - 기존 유지)
    # ================================================================
    inc5 = mgr.create_incident(
        title="웹 서비스 DDoS 공격",
        severity="critical",
        category="ddos",
        description="메인 웹 서비스(www.example.com)에 대한 HTTP Flood DDoS 공격 탐지. "
                    "평시 대비 트래픽 약 50배 증가.",
        source_ip="다수 (봇넷 추정)",
        affected_assets="www.example.com (LB-01, WEB-01~04)",
    )
    tm.add_event(inc5, "detection", "네트워크 모니터링: 비정상 트래픽 급증 탐지", actor="NOC")

    mgr.close()
    print(f"[+] 샘플 데이터 생성 완료 (인시던트 {inc1}~{inc5})")
    print(f"    - INC-{inc1}: 3CX 공급망 공격 (critical, closed)")
    print(f"    - INC-{inc2}: SSH 브루트포스 (high, containment)")
    print(f"    - INC-{inc3}: Emotet 말웨어 (critical, containment)")
    print(f"    - INC-{inc4}: CEO 사칭 피싱 (medium, closed)")
    print(f"    - INC-{inc5}: DDoS 공격 (critical, open)")


if __name__ == "__main__":
    db = sys.argv[1] if len(sys.argv) > 1 else None
    seed(db)
