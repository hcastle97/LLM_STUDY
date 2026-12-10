# 침해사고대응 분석 포트폴리오

## Operation Dark Vine - APT 공격 시나리오 대응 분석

> 가상의 금융회사 "한국디지털금융(KDF)"을 대상으로 한 APT 공격 시나리오를 구성하고,
> 침해사고대응 분석가 관점에서 탐지 → 분석 → 차단 → 제거 → 복구 → 사후분석 전 과정을 수행한 포트폴리오입니다.

---

## 시나리오 개요

| 항목 | 내용 |
|------|------|
| **작전명** | Operation Dark Vine |
| **공격 그룹** | DarkVine (가상의 APT 그룹) |
| **표적** | 한국디지털금융(KDF) - 직원 500명 규모 금융회사 |
| **공격 목적** | 고객 금융거래 데이터 탈취 |
| **공격 기간** | 2024-11-18 ~ 2024-11-25 (8일간) |
| **탐지 시점** | 2024-11-25 09:15 KST |
| **대응 프레임워크** | NIST SP 800-61 Rev.2 |
| **MITRE ATT&CK** | T1566.001, T1059.001, T1055, T1003, T1021.001, T1048 외 |

## 공격 체인 (Kill Chain)

```
[정찰] → [무기화] → [전달] → [악용] → [설치] → [C2] → [목적달성]
  │         │         │        │        │       │        │
 OSINT    악성문서   스피어    매크로   RAT    HTTPS    데이터
 LinkedIn  HWP     피싱메일  PowerShell 설치  Beacon   유출
```

## 프로젝트 구조

```
incident-response-portfolio/
├── README.md                           # 프로젝트 개요 (현재 파일)
├── scenario/
│   └── scenario_overview.md            # 공격 시나리오 상세
├── artifacts/                          # 분석 아티팩트
│   ├── logs/
│   │   ├── windows_security.log        # Windows 보안 이벤트 로그
│   │   ├── sysmon.log                  # Sysmon 프로세스 모니터링 로그
│   │   ├── firewall.log                # 방화벽 로그
│   │   ├── proxy.log                   # 웹 프록시 로그
│   │   └── ids_alerts.log              # IDS/Suricata 탐지 로그
│   ├── network/
│   │   └── traffic_analysis.md         # 네트워크 트래픽 분석
│   ├── memory/
│   │   └── memory_analysis.md          # 메모리 포렌식 분석
│   └── malware/
│       └── malware_analysis.md         # 악성코드 정적/동적 분석
├── analysis/                           # 대응 단계별 분석
│   ├── 01_detection.md                 # 1단계: 탐지 및 초기대응
│   ├── 02_analysis.md                  # 2단계: 심층 분석
│   ├── 03_containment.md              # 3단계: 차단 및 격리
│   ├── 04_eradication.md              # 4단계: 제거
│   ├── 05_recovery.md                 # 5단계: 복구
│   └── 06_lessons_learned.md          # 6단계: 사후분석 및 개선
├── timeline/
│   └── attack_timeline.md             # 공격 타임라인 재구성
├── ioc/
│   └── ioc_report.md                  # 침해지표(IOC) 보고서
├── report/
│   └── incident_report.md             # 최종 침해사고 보고서
└── tools/
    └── tools_used.md                  # 사용 도구 및 기법
```

## 사용 기술 / 도구

| 분야 | 도구 |
|------|------|
| 로그 분석 | Splunk, ELK Stack, Windows Event Viewer |
| 네트워크 분석 | Wireshark, Zeek, NetworkMiner |
| 메모리 포렌식 | Volatility 3 |
| 악성코드 분석 | IDA Pro, x64dbg, YARA, VirusTotal |
| 위협 인텔리전스 | MITRE ATT&CK, AlienVault OTX |
| 사고대응 | TheHive, MISP |
| 디스크 포렌식 | Autopsy, FTK Imager |

## 대응 프레임워크

본 분석은 **NIST SP 800-61 Rev.2 (Computer Security Incident Handling Guide)** 를 기반으로 수행되었습니다.

```
┌─────────┐    ┌─────────┐    ┌──────────────┐    ┌─────────────┐
│  준비    │ →  │  탐지/  │ →  │  차단/제거/  │ →  │  사후활동   │
│         │    │  분석    │    │  복구        │    │             │
└─────────┘    └─────────┘    └──────────────┘    └─────────────┘
```

---

> **면책사항**: 본 포트폴리오의 모든 시나리오, IP 주소, 도메인, 조직명은 가상입니다.
> 교육 및 역량 시연 목적으로 작성되었으며, 실제 공격 기법의 악용을 의도하지 않습니다.
