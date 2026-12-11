# 3CX 공급망 공격 통합 시나리오

## 개요

이 디렉토리는 **3CX Supply Chain Attack (2023)**을 기반으로 한 통합 보안관제 시나리오의 공통 데이터를 포함합니다. 실제 사건의 IOC, 공격 기법, 타임라인을 활용하여 가상 기업 "SecureTech Corp"의 감염 시나리오를 시뮬레이션합니다.

## 실제 사례 참조

| 항목 | 내용 |
|------|------|
| **사건명** | 3CX Supply Chain Attack |
| **MITRE ATT&CK 캠페인** | C0057 |
| **위협 그룹** | Lazarus Group (UNC4736 / LABYRINTH CHOLLIMA) |
| **소속** | 북한 정찰총국 (RGB) |
| **공격 시기** | 2023년 3월 |
| **최초 공개** | 2023-03-29 (CrowdStrike) |
| **별칭** | SmoothOperator (SentinelOne 명명) |
| **피해 규모** | 60만+ 고객에게 트로이화된 업데이트 배포 |
| **특징** | 사상 최초 연쇄 소프트웨어 공급망 공격 (X_TRADER → 3CX) |

## 공격 메커니즘

```
정상 서명된 3CXDesktopApp.exe
    ↓ DLL Side-Loading (T1574.002)
트로이화된 ffmpeg.dll
    ↓ 페이로드 복호화 (T1140)
d3dcompiler_47.dll (FEEDFACE 마커)
    ↓ 7일 슬립 타이머 (T1497.003)
GitHub IconStorages 레포에서 ICO 파일 다운로드
    ↓ C2 주소 복호화
ICONIC Loader → VEILEDSIGNAL 최종 페이로드
    ↓ C2 통신 (T1071.001, T1573.002)
정보 수집 (T1005) → 데이터 유출 (T1041)
```

## 시뮬레이션 환경

### 가상 기업: SecureTech Corp
- **업종**: IT 보안 솔루션
- **직원 수**: 200명
- **도메인**: securetech.local

### 네트워크 구성
| 호스트 | IP | 역할 |
|--------|-----|------|
| DESKTOP-SEC042 | 172.16.10.42 | 감염 PC (Sales팀 직원 j.kim) |
| DC-01 | 172.16.0.10 | Active Directory 도메인 컨트롤러 |
| FILE-01 | 172.16.0.20 | 파일 서버 |
| FW-01 | 10.0.0.1 | 방화벽 (Palo Alto PA-820) |
| SIEM-01 | 172.16.0.50 | SIEM 서버 (Splunk) |

## 파일 구성

| 파일 | 설명 |
|------|------|
| `scenario.json` | 시나리오 메타데이터 (실제 사례 참조, 환경 설정, 위협 행위자 프로필, MITRE ATT&CK 매핑) |
| `network_topology.json` | SecureTech Corp 네트워크 토폴로지 |
| `iocs.json` | 실제 IOC 목록 (파일 해시, C2 도메인 21개, URL) |
| `timeline.json` | 전체 공격 타임라인 (8개 Phase, MITRE 매핑 포함) |
| `logs/sysmon.log` | Sysmon 이벤트 로그 (프로세스 생성, 네트워크 연결, DLL 로드, DNS 쿼리) |
| `logs/proxy.log` | Squid 프록시 로그 (ICO 다운로드, C2 통신, 정상 트래픽) |
| `logs/firewall.log` | 방화벽 로그 (C2 아웃바운드, 내부 스캔, DNS) |
| `logs/edr_alerts.json` | EDR 알림 (DLL 사이드로딩, C2 탐지, 데이터 유출 등) |

## MITRE ATT&CK 기술 매핑

| 기술 ID | 이름 | 전술 |
|---------|------|------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Initial Access |
| T1574.002 | Hijack Execution Flow: DLL Side-Loading | Persistence, Defense Evasion |
| T1140 | Deobfuscate/Decode Files or Information | Defense Evasion |
| T1573.002 | Encrypted Channel: Asymmetric Cryptography | Command and Control |
| T1071.001 | Application Layer Protocol: Web Protocols | Command and Control |
| T1497.003 | Virtualization/Sandbox Evasion: Time Based Evasion | Defense Evasion |
| T1027 | Obfuscated Files or Information | Defense Evasion |
| T1553.002 | Subvert Trust Controls: Code Signing | Defense Evasion |
| T1005 | Data from Local System | Collection |
| T1041 | Exfiltration Over C2 Channel | Exfiltration |

## 연동 도구

### Log Analyzer
```bash
cd ../log-analyzer
python -m log_analyzer ../shared/logs/sysmon.log -t sysmon
python -m log_analyzer ../shared/logs/proxy.log -t proxy
python -m log_analyzer ../shared/logs/sysmon.log ../shared/logs/proxy.log ../shared/logs/firewall.log
```

### Mini-SIEM
```bash
cd ../mini-siem
python -m siem run ../shared/logs/firewall.log --rules rules/ --alert-log alerts.jsonl
python -m siem query alerts --severity critical
```

## 참고 보고서

1. **CrowdStrike** - "CrowdStrike Detects and Prevents Active Intrusion Campaign Targeting 3CXDesktopApp Customers" (2023-03-29)
2. **SentinelOne** - "SmoothOperator: Ongoing Campaign Trojanizes 3CX Software in Software Supply Chain Attack" (2023-03-29)
3. **Mandiant** - "3CX Software Supply Chain Compromise" (2023-04-20)
4. **MITRE ATT&CK** - Campaign C0057: 3CX Compromise
5. **Volexity** - "3CX Supply Chain Compromise Leads to ICONIC Incident" (2023-03-30)
6. **Symantec** - "X_Trader Supply Chain Attack Affects Critical Infrastructure Organizations" (2023-04-21)
7. **CISA** - Alert AA23-089A: "Supply Chain Attack Against 3CXDesktopApp" (2023-03-30)
