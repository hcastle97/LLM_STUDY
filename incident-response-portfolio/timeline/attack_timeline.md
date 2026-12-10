# 공격 타임라인 재구성

## Operation Dark Vine - 전체 타임라인

> 본 타임라인은 로그 분석, 메모리 포렌식, 네트워크 트래픽 분석을 종합하여 재구성한 것입니다.
> 모든 시각은 KST (UTC+9) 기준입니다.

---

## Phase 1: 정찰 (2024-11-01 ~ 11-17)

| 시각 (KST) | 출발지 | 목적지 | 행위 | MITRE ATT&CK | 근거 |
|------------|--------|--------|------|---------------|------|
| 11/01~11/10 | 외부 | LinkedIn / 회사 홈페이지 | 타겟 조직 임직원 정보 수집 (인사팀 박지연, IT인프라팀 이승호) | T1593 Search Open Websites | 피싱 메일 내용에 내부 용어 사용, 직급 정확히 기재 |
| 11/10~11/14 | 외부 | 채용사이트 | 보안 솔루션 정보 수집 (CrowdStrike Falcon, Cisco AnyConnect) | T1589 Gather Victim Identity Info | 채용공고 "정보보안 담당자" 항목에 솔루션명 명시 |
| 11/15 | 외부 | Namecheap | 공격 도메인 등록: darkcloud[.]live, cloudfront-cdn[.]xyz | T1583.001 Acquire Infrastructure: Domains | WHOIS 등록일 2024-10-10, 10-12 |
| 11/16~11/17 | 외부 | Vultr VPS | C2 서버 구축 (45.77.128[.]93), Let's Encrypt 인증서 발급 | T1583.003 Acquire Infrastructure: VPS | SSL 인증서 발급일 2024-10-15 |

---

## Phase 2: 무기화 & 전달 (2024-11-18)

| 시각 (KST) | 출발지 | 목적지 | 행위 | MITRE ATT&CK | 근거 |
|------------|--------|--------|------|---------------|------|
| 11/18 08:32 | hr-notice@kdf-benefits[.]com | park.jy@kdf.co.kr | 스피어피싱 메일 발송 ("2024년 하반기 연봉협상 안내") | T1566.001 Spearphishing Attachment | 메일서버 로그, 메일 헤더 분석 |
| 11/18 09:45 | parkjy (10.10.10.112) | - | 피싱 메일 열람 및 첨부파일 다운로드 | T1204.002 User Execution: Malicious File | Windows Security 4688, Sysmon Event 11 |

---

## Phase 3: 악용 & 설치 (2024-11-18)

| 시각 (KST) | 출발지 | 목적지 | 행위 | MITRE ATT&CK | 근거 |
|------------|--------|--------|------|---------------|------|
| 11/18 09:47:23 | parkjy (10.10.10.112) | - | hwp.exe로 악성 HWP 문서 실행 | T1204.002 User Execution | Sysmon Event 1 (PID 7824) |
| 11/18 09:47:31 | parkjy (10.10.10.112) | - | hwp.exe → gbb.exe (PostScript 엔진) 자식 프로세스 생성 | T1059 Command and Scripting Interpreter | Sysmon Event 1 (PID 8156) |
| 11/18 09:47:33 | parkjy (10.10.10.112) | - | gbb.exe → cmd.exe → powershell.exe 실행 체인 (-nop -w hidden -enc) | T1059.001 PowerShell | Sysmon Event 1 (PID 9012, 2340) |
| 11/18 09:47:34 | 10.10.10.112:49847 | 45.77.128[.]93:443 | PowerShell이 C2에서 페이로드 다운로드 (cdn-storage.darkcloud[.]live/assets/update.dat) | T1105 Ingress Tool Transfer | Sysmon Event 3, 방화벽 로그, IDS SID:2028371 |
| 11/18 09:47:40 | parkjy (10.10.10.112) | - | update.exe 파일 생성 (%LOCALAPPDATA%\Temp\) | T1105 Ingress Tool Transfer | Sysmon Event 11 |
| 11/18 09:47:41 | parkjy (10.10.10.112) | - | update.exe 실행 (VineRAT) | T1055.012 Process Hollowing | Sysmon Event 1 (PID 4488), Security 4688 |
| 11/18 09:47:43 | 10.10.10.112:49852 | 45.77.128[.]93:443 | C2 서버로 최초 비콘 전송 (시스템 정보) | T1071.001 Web Protocols | Sysmon Event 3, 방화벽 로그, IDS SID:2028372 |
| 11/18 09:47:55 | parkjy (10.10.10.112) | - | svchost_helper.exe 생성 (%APPDATA%\Microsoft\) | T1036.005 Masquerading: Match Legitimate Name | Sysmon Event 11 |
| 11/18 09:47:56 | parkjy (10.10.10.112) | - | 레지스트리 Run 키에 "WindowsUpdateHelper" 등록 | T1547.001 Registry Run Keys | Sysmon Event 13 |
| 11/18 09:48:10 | parkjy (10.10.10.112) | - | 작업 스케줄러에 "UpdateCheck" 태스크 등록 (4시간 간격) | T1053.005 Scheduled Task | Windows Security 4698 |

---

## Phase 4: C2 통신 (2024-11-18 ~ 11-25)

| 시각 (KST) | 출발지 | 목적지 | 행위 | MITRE ATT&CK | 근거 |
|------------|--------|--------|------|---------------|------|
| 11/18 10:15~ | 10.10.10.112 | 45.77.128[.]93:443 | C2 비콘 (20~40분 간격, 업무시간), HTTPS POST /api/v2/status | T1071.001 Web Protocols | 방화벽 로그 (약 120건), IDS SID:2028372 |
| 11/18~11/25 (비업무) | 10.10.10.112 | 45.77.128[.]93:443 | C2 비콘 (약 2시간 간격, 비업무시간) | T1029 Scheduled Transfer | 방화벽 로그 |
| 11/22 15:30 | 10.10.10.112:55001 | 103.45.67[.]221:443 | Fallback C2 접속 (cdn-assets.cloudfront-cdn[.]xyz) | T1008 Fallback Channels | 방화벽 로그, IDS SID:2028373 |

---

## Phase 5: 내부 정찰 & 자격증명 수집 (2024-11-20)

| 시각 (KST) | 출발지 | 목적지 | 행위 | MITRE ATT&CK | 근거 |
|------------|--------|--------|------|---------------|------|
| 11/20 14:15 | parkjy (10.10.10.112) | - | C2 명령 수신: 내부 정찰 시작 | T1059.001 PowerShell | 네트워크 비콘 패킷 디코딩 |
| 11/20 14:18 | parkjy (10.10.10.112) | kdf.local DC | `net user /domain` 실행 (도메인 사용자 열거) | T1087.002 Domain Account Discovery | Security 4688 |
| 11/20 14:19 | parkjy (10.10.10.112) | kdf.local DC | `net group "Domain Admins" /domain` 실행 | T1069.002 Domain Groups Discovery | Security 4688 |
| 11/20 14:20:01~05 | 10.10.10.112 | 10.10.10.87 | SMB 로그온 시도 실패 3건 (administrator, admin, lee.sh) | T1110.001 Brute Force | Security 4625 (10.10.10.87) |
| 11/20 14:23:08 | 10.10.10.112:51234 | 10.10.10.87:3389 | 이승호 PC로 RDP 접속 (탈취된 lee.sh 자격증명 사용) | T1021.001 Remote Desktop Protocol | Security 4648 (10.10.10.112), 4624 LogonType 10 (10.10.10.87), 방화벽 로그 |
| 11/20 14:35:22 | lee.sh (10.10.10.87) | lsass.exe | Mimikatz 실행 (m.exe sekurlsa::logonpasswords) → 도메인 관리자 자격증명 획득 | T1003.001 LSASS Memory | Sysmon Event 8 (CreateRemoteThread), Event 10 (ProcessAccess 0x1010), Security 4688 |
| 11/20 14:40~41 | lee.sh (10.10.10.87) | kdf.local DC | `net group "Domain Admins" /domain`, `nltest /dclist:kdf.local` | T1087.002 / T1018 Remote System Discovery | Security 4688 |

---

## Phase 6: 내부 이동 (2024-11-21 ~ 11-23)

| 시각 (KST) | 출발지 | 목적지 | 행위 | MITRE ATT&CK | 근거 |
|------------|--------|--------|------|---------------|------|
| 11/21 10:12:28 | 10.10.10.87 (lee.sh) | 10.10.20.10:445 (AD DC) | PsExec으로 도메인 컨트롤러 접근 (Domain Admin 권한) | T1021.002 SMB/Windows Admin Shares | 방화벽 로그, IDS SID:2013926 |
| 11/21 10:12:30 | 10.10.10.87 | 10.10.20.10 | PSEXESVC.exe 업로드 및 서비스 설치 | T1569.002 Service Execution | Security 7045, 4697 |
| 11/21 10:15:44 | lee.sh (10.10.20.10) | - | DC에서 cmd.exe 실행 (PSEXESVC 자식 프로세스) | T1059.003 Windows Command Shell | Security 4688 |
| 11/23 23:10:02 | 10.10.20.10 | 10.10.20.50:445 | DC → DB서버 SMB 접근 | T1021.002 SMB/Admin Shares | 방화벽 로그 |
| 11/23 23:10:05 | 10.10.20.10 | 10.10.20.50:1433 | DB서버 SQL 접속 (lee.sh 계정) | T1021 Remote Services | Security 4624, 방화벽 로그 |

---

## Phase 7: 데이터 수집 & 유출 (2024-11-23 ~ 11-24)

| 시각 (KST) | 출발지 | 목적지 | 행위 | MITRE ATT&CK | 근거 |
|------------|--------|--------|------|---------------|------|
| 11/23 23:14:22 | lee.sh (10.10.20.50) | KDF_PROD DB | sqlcmd로 Transactions 테이블 대량 조회 (2024-01-01 이후, 약 85만 건) → export.csv 저장 | T1005 Data from Local System | Security 4688, SQL Audit 로그 |
| 11/24 01:30:11 | lee.sh (10.10.20.50) | - | 7za.exe로 데이터 압축 및 암호화 분할 (data.7z.001~003, 총 132MB) | T1560.001 Archive via Utility | Security 4688 |
| 11/24 02:00:15 | 10.10.20.50:54001 | 45.77.128[.]93:443 | 1차 유출: data.7z.001 (50MB), HTTPS POST /api/v2/upload | T1041 Exfil Over C2 Channel | 방화벽 로그, IDS SID:2028374, SID:9000001 |
| 11/24 02:32:44 | 10.10.20.50:54123 | 45.77.128[.]93:443 | 2차 유출: data.7z.002 (50MB) | T1041 Exfil Over C2 Channel | 방화벽 로그, IDS SID:2028374 |
| 11/24 03:05:22 | 10.10.20.50:54256 | 45.77.128[.]93:443 | 3차 유출: data.7z.003 (32MB) | T1041 Exfil Over C2 Channel | 방화벽 로그, IDS SID:2028374 |

---

## Phase 8: 탐지 & 대응 (2024-11-25~)

| 시각 (KST) | 주체 | 행위 | 비고 |
|------------|------|------|------|
| 11/25 09:15 | SOC 분석관 | SIEM 대시보드에서 DB서버(10.10.20.50) → 외부(45.77.128.93)로의 비정상 대량 HTTPS 트래픽 발견 | 주말 새벽 132MB 아웃바운드 |
| 11/25 09:30 | SOC 분석관 | IDS 알림 검토 — SID:2028374 (Large Outbound Transfer) 3건, SID:9000001 (Policy Violation) 3건 확인 | 서버망→외부 직접 연결 정책 위반 |
| 11/25 09:45 | IR 팀장 | 침해사고 선언 (Severity: Critical), IR 팀 소집 | NIST 800-61 절차 개시 |
| 11/25 10:00 | IR 분석관 | 45.77.128.93 역추적 — Vultr VPS, C2 도메인 darkcloud[.]live 연관 확인 | 위협 인텔리전스 조회 |
| 11/25 10:15 | 네트워크팀 | 방화벽에서 45.77.128.93, 103.45.67.221 차단 (Outbound/Inbound 모두) | 긴급 차단 |
| 11/25 10:30 | IR 분석관 | PARKJY-PC (10.10.10.112) 메모리 덤프 수집 (WinPMem) | 증거 보전 |
| 11/25 10:45 | 네트워크팀 | PARKJY-PC, LEESH-PC 네트워크 격리 (VLAN 변경) | 감염 확산 차단 |
| 11/25 11:00 | IR 분석관 | SIEM 로그 역추적 — 10.10.10.112의 C2 비콘 약 120건 확인 (11/18~) | Splunk 쿼리 |
| 11/25 11:30 | IR 분석관 | Sysmon 로그 분석 — hwp.exe → gbb.exe → cmd.exe → powershell.exe 체인 발견, 최초 감염 시점 11/18 09:47 확정 | 프로세스 트리 재구성 |
| 11/25 12:00 | IR 분석관 | 메모리 포렌식 — Volatility3로 update.exe, svchost_helper.exe 식별, C2 연결 확인 | Volatility pslist, netscan, malfind |
| 11/25 13:00 | IR 분석관 | 내부 이동 경로 추적 — RDP(10.10.10.112→10.10.10.87), PsExec(10.10.10.87→10.10.20.10), SMB(→10.10.20.50) | 방화벽+Security 로그 상관분석 |
| 11/25 14:00 | IR 분석관 | Mimikatz 사용 확인 — Sysmon Event 8, 10에서 m.exe → lsass.exe 접근 발견 | 자격증명 유출 범위 확인 |
| 11/25 15:00 | IR 팀장 | 경영진 1차 보고 — 고객 금융거래 데이터 약 85만 건 유출 추정 | 보고 체계 |
| 11/25 15:30 | 시스템팀 | 감염 PC 2대(PARKJY-PC, LEESH-PC) 디스크 이미징 → 증거 보전 | FTK Imager |
| 11/25 16:00 | 시스템팀 | AD DC, DB서버 보안 점검 — 추가 악성코드 없음 확인, PSEXESVC 잔여물 제거 | 클린 확인 |
| 11/25 16:30 | 보안팀 | 도메인 전체 비밀번호 강제 변경 정책 적용 | AD 그룹 정책 |
| 11/25 17:00 | 보안팀 | sa 계정 비밀번호 변경, SQL 인증 → Windows 인증으로 전환 | DB 보안 강화 |
| 11/25 18:00 | IR 분석관 | 악성코드 정적/동적 분석 완료 — VineRAT v2.1 식별, IOC 목록 확정 | Sandbox, IDA Pro |
| 11/26 09:00 | 보안팀 | EDR (CrowdStrike) IOC 등록 — 전사 단말 스캔 실행 | 추가 감염 여부 점검 |
| 11/26 10:00 | 보안팀 | 전사 스캔 결과 — 추가 감염 단말 없음 확인 | CrowdStrike 콘솔 |
| 11/26 11:00 | 시스템팀 | 감염 PC 2대 OS 재설치 완료, 업무 복귀 | 클린 빌드 |
| 11/26 14:00 | 법무팀 | KISA 개인정보 침해사고 신고 (접수번호 발급) | 24시간 이내 신고 의무 |
| 11/26 14:00 | 법무팀 | 개인정보보호위원회 신고 | 개인정보보호법 제34조 |
| 11/27 | IR 팀 | 최종 침해사고 보고서 작성 완료 | 사후 분석 포함 |
| 11/28 | 보안팀 | 사후 개선과제 도출 및 보안 강화 로드맵 수립 | Lessons Learned |

---

## 타임라인 시각화 요약

```
11/01          11/18       11/20       11/21      11/23~24      11/25
  │              │           │           │           │            │
  ▼              ▼           ▼           ▼           ▼            ▼
[정찰]      [피싱/감염]  [자격증명    [DC 접근]   [데이터      [탐지/
             hwp→RAT     수집/RDP]    PsExec     유출 132MB]   대응]
                          Mimikatz
```
