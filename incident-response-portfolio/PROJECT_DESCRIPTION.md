# 프로젝트 설명서: 3CX 공급망 공격 보안관제 시뮬레이션

## 1. 프로젝트 개요

### 1.1 프로젝트 목적

본 프로젝트는 **보안관제(SOC) 역량을 종합적으로 시연**하기 위한 개인 포트폴리오입니다. 2023년 발생한 실제 사이버 공격 사례인 **3CX 소프트웨어 공급망 공격(MITRE ATT&CK Campaign C0057)**을 모델로 삼아, 보안관제 운영에 필요한 5가지 핵심 도구를 직접 개발하고, 하나의 통합 시나리오로 연결하여 End-to-End 인시던트 대응 파이프라인을 구현했습니다.

### 1.2 프로젝트 특징

| 항목 | 내용 |
|------|------|
| **실제 사례 기반** | 2023년 3CX 공급망 공격(C0057)의 실제 IOC, MITRE ATT&CK 기법, 공격 체인을 그대로 반영 |
| **End-to-End 파이프라인** | 로그 수집 → 파싱 → 상관분석 → 위협 인텔리전스 조회 → 대시보드 시각화 → 인시던트 대응까지 전 과정 |
| **5개 보안 도구** | 각각 독립 동작하면서 하나의 시나리오로 통합 |
| **실무 워크플로우 재현** | 가상 기업 SecureTech Corp의 SOC 관점에서 실제 대응 절차 시뮬레이션 |
| **MITRE ATT&CK 매핑** | 10개 공격 기법(TTP)에 대한 탐지 및 대응 커버리지 |

### 1.3 기술 스택

```
Backend : Python 3 (표준 라이브러리 중심), Flask, SQLite3
Frontend: HTML5/CSS3/JavaScript (ES5+), Canvas API
Data    : YAML, JSON, STIX 2.1
Rules   : Sigma 형식 (YAML 기반 탐지 룰)
Test    : pytest
```

---

## 2. 실제 사례: 3CX 공급망 공격 (2023)

### 2.1 사건 개요

3CX는 전 세계 60만 고객, 1,200만 일일 사용자를 보유한 VoIP/PBX 소프트웨어 기업입니다. 2023년 3월, 북한의 **Lazarus Group(UNC4736 / LABYRINTH CHOLLIMA)**이 3CX의 공식 데스크톱 앱에 백도어를 삽입하여 고객에게 배포한 사건이 발생했습니다.

Mandiant에 의해 **사상 최초의 연쇄 소프트웨어 공급망 공격(cascaded software supply chain compromise)**으로 명명된 이 사건은, 먼저 Trading Technologies의 X_TRADER를 감염시킨 뒤 → 3CX 직원이 이를 설치하여 → 3CX 빌드 서버가 침투당하고 → 60만 고객에게 악성 소프트웨어가 배포되는 다단계 공급망 침해를 보여줍니다.

### 2.2 위협 행위자

| 항목 | 내용 |
|------|------|
| 그룹명 | **Lazarus Group** |
| 별칭 | UNC4736 (Mandiant), LABYRINTH CHOLLIMA (CrowdStrike), Hidden Cobra, Zinc |
| 국가 | 북한 (DPRK) |
| 소속 | 정찰총국 (Reconnaissance General Bureau) |
| 동기 | 금전적 이득, 사이버 간첩 |
| 수준 | APT (Advanced Persistent Threat) |

### 2.3 공격 체인 (Kill Chain)

```
┌─────────────────────────────────────────────────────────────────┐
│  Phase 1: X_TRADER 감염 (Trading Technologies)                   │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │ Lazarus Group → X_TRADER 소프트웨어 백도어 삽입              │    │
│  └───────────────────────┬─────────────────────────────────┘    │
│                          ▼                                       │
│  Phase 2: 3CX 직원 PC 감염                                       │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │ 3CX 직원이 감염된 X_TRADER 설치 → 직원 PC 감염               │    │
│  └───────────────────────┬─────────────────────────────────┘    │
│                          ▼                                       │
│  Phase 3: 3CX 빌드 서버 침투                                     │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │ 직원 PC → 내부 횡적 이동 → 3CX 빌드 서버 접근                 │    │
│  └───────────────────────┬─────────────────────────────────┘    │
│                          ▼                                       │
│  Phase 4: 3CXDesktopApp 백도어 삽입                               │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │ DLL 사이드로딩 체인:                                         │    │
│  │   3CXDesktopApp.exe                                       │    │
│  │     └→ ffmpeg.dll (트로이목마 DLL)                           │    │
│  │          └→ d3dcompiler_47.dll (FEEDFACE 마커, 암호화 페이로드)│    │
│  │               └→ GitHub ICO 파일에서 C2 주소 추출              │    │
│  │                    └→ VEILEDSIGNAL 최종 백도어 실행            │    │
│  └───────────────────────┬─────────────────────────────────┘    │
│                          ▼                                       │
│  Phase 5: 60만 고객에게 배포 (정상 업데이트 채널)                    │
└─────────────────────────────────────────────────────────────────┘
```

### 2.4 MITRE ATT&CK 기법 매핑 (C0057)

| 기법 ID | 기법명 | 전술 | 본 프로젝트 탐지 도구 |
|---------|--------|------|---------------------|
| T1195.002 | Supply Chain Compromise | Initial Access | Incident Response Tool |
| T1574.002 | DLL Side-Loading | Persistence / Defense Evasion | Log Analyzer, Mini-SIEM |
| T1140 | Deobfuscate/Decode Files | Defense Evasion | Log Analyzer |
| T1573.002 | Encrypted Channel (Asymmetric) | Command and Control | Threat Intel Platform |
| T1071.001 | Web Protocols (HTTPS) | Command and Control | Mini-SIEM, Threat Intel Platform |
| T1497.003 | Time Based Evasion | Defense Evasion | Mini-SIEM |
| T1027 | Obfuscated Files | Defense Evasion | Log Analyzer |
| T1553.002 | Code Signing | Defense Evasion | Threat Intel Platform |
| T1005 | Data from Local System | Collection | Incident Response Tool |
| T1041 | Exfiltration Over C2 Channel | Exfiltration | Mini-SIEM |

### 2.5 주요 IOC (침해지표)

본 프로젝트에 사용된 IOC는 모두 공개된 보안 보고서에서 수집한 **실제 침해지표**입니다.

**파일 해시 (SHA256)**:
- `ffmpeg.dll`: `7986bbaee8940da11ce089383521ab420c443ab7b15ed42aed91fd31ce833896`
- `d3dcompiler_47.dll`: `11be1803e2e307b647a8a7e02d128335c448ff741bf06bf52b332e0bbf423b03`
- `3CXDesktopApp-18.12.407.msi`: `aa124a4b4df12b34e74ee7f6c683b2ebec4ce9a8edcf9be345823b4fdcded281`
- `3CXDesktopApp-18.12.416.msi`: `59e1edf4d82fae4978e97512b0331b7eb21dd4b838b850ba46794d9c7a2c0983`

**C2 도메인** (21개, 클라우드 서비스 위장):
- `akamaicontainer.com`, `azuredeploystore.com`, `glcloudservice.com` 등
- Akamai, Azure, Google Cloud, AWS를 위장한 도메인명 사용

**GitHub ICO URL** (C2 주소 추출용):
- `raw.githubusercontent.com/IconStorages/images/main/icon0.ico` ~ `icon11.ico`

### 2.6 참고 보고서

| 출처 | 보고서명 | 주요 내용 |
|------|---------|----------|
| **Mandiant** (Google) | 3CX Software Supply Chain Compromise | 연쇄 공급망 공격 최초 규명, X_TRADER→3CX 체인 |
| **CrowdStrike** | LABYRINTH CHOLLIMA 분석 | CrowdStrike Falcon 최초 탐지, Lazarus 귀인 |
| **SentinelOne** | SmoothOperator 보고서 | DLL 사이드로딩 메커니즘 상세 분석 |
| **Volexity** | ICONIC Incident 보고서 | C2 인프라 및 VEILEDSIGNAL 분석 |
| **CISA** | Alert AA23-089A | 미국 사이버보안국 공급망 공격 권고 |
| **MITRE ATT&CK** | Campaign C0057 | 공격 기법 TTP 체계적 분류 |

---

## 3. 시뮬레이션 환경: SecureTech Corp

### 3.1 가상 기업 설정

본 프로젝트는 **SecureTech Corp**이라는 가상의 IT 보안 솔루션 기업이 3CXDesktopApp 업데이트를 통해 감염된 상황을 시뮬레이션합니다.

| 항목 | 설정 |
|------|------|
| 기업명 | SecureTech Corp |
| 업종 | IT 보안 솔루션 |
| 직원 수 | 200명 |
| 도메인 | securetech.local |
| 감염 장비 수 | 12대 |
| 사용 버전 | 3CXDesktopApp v18.12.416 |

### 3.2 네트워크 토폴로지

```
                        ┌──────────────────┐
                        │    Internet      │
                        └────────┬─────────┘
                                 │
                        ┌────────┴─────────┐
                        │   FW-01          │
                        │  10.0.0.1        │
                        │  Palo Alto PA-820│
                        └────────┬─────────┘
                                 │
              ┌──────────────────┼──────────────────┐
              │                  │                  │
     ┌────────┴──────┐  ┌───────┴───────┐  ┌──────┴────────┐
     │   DMZ Zone    │  │  Server Zone  │  │  Client Zone  │
     │  10.0.1.0/24  │  │ 172.16.0.0/24│  │172.16.10.0/24 │
     └───────────────┘  └───────┬───────┘  └──────┬────────┘
                                │                  │
                    ┌───────────┼─────────┐        │
                    │           │         │        │
              ┌─────┴────┐ ┌───┴────┐ ┌──┴───┐ ┌──┴────────────┐
              │  DC-01   │ │FILE-01 │ │SIEM  │ │ DESKTOP-SEC042│
              │172.16.0.10│ │   .20  │ │ .50  │ │  172.16.10.42 │
              │   AD/DNS │ │파일서버 │ │Splunk│ │  ★ 최초 감염  │
              └──────────┘ └────────┘ └──────┘ └───────────────┘
```

### 3.3 시뮬레이션 타임라인

**감염 일시**: 2023-03-22 14:00 (KST) — 사용자 j.kim이 3CXDesktopApp 업데이트 실행
**활성화 일시**: 2023-03-29 09:00 (KST) — 7일 슬립 타이머 만료, C2 통신 시작
**탐지 일시**: 2023-03-29 10:30 (KST) — EDR(CrowdStrike Falcon)이 비정상 행위 탐지

전체 8단계 타임라인:

| 단계 | 시각 | 이벤트 |
|------|------|--------|
| 1. 감염 | 03-22 14:00 | 3CXDesktopApp 업데이트, ffmpeg.dll 사이드로딩, 7일 슬립 |
| 2. 활성화 | 03-29 09:00 | 슬립 만료, GitHub ICO 파일에서 C2 주소 추출 |
| 3. C2 통신 | 03-29 09:05 | HTTPS C2 연결 (akamaicontainer.com 등) |
| 4. 정보 수집 | 03-29 09:10 | 시스템 정보, 브라우저 자격증명 수집 |
| 5. 데이터 유출 | 03-29 09:30 | 수집 데이터 C2 채널로 전송 |
| 6. 탐지 | 03-29 10:30 | EDR 탐지 → SOC 알림 → INC-2023-0329 생성 |
| 7. 대응 | 03-29 11:00 | 격리, C2 차단, 3CX 제거, 포렌식 |
| 8. 복구 | 03-29 14:00 | PC 재설치, 대체 솔루션 배포, KISA 신고 |

---

## 4. 보안 도구 상세

### 4.1 Log Analyzer (로그 분석 도구)

**역할**: 다양한 보안 로그를 파싱하고 이상 징후를 자동 탐지하는 첫 번째 분석 단계

**아키텍처**:
```
                   ┌───────────────────┐
   로그 파일 ──→   │     Parsers       │
   (sysmon,       │  ┌─────────────┐  │
    proxy,        │  │ SysmonParser│  │   ┌──────────┐    ┌──────────┐
    auth,         │  │ ProxyParser │  ├──→│ Detector │───→│ Reporter │
    iptables,     │  │ AuthParser  │  │   │ (이상탐지) │    │ (보고서)  │
    syslog,       │  │ IptablesP.  │  │   └──────────┘    └──────────┘
    access)       │  │ SyslogParser│  │
                  │  │ AccessParser│  │
                  │  │ NginxParser │  │
                  │  └─────────────┘  │
                  └───────────────────┘
```

**주요 모듈**:
- `parsers.py` — 7종 로그 파서 (Sysmon, Proxy, Auth, Iptables, Syslog, Apache Access, Nginx)
- `detector.py` — 브루트포스, 포트 스캔, DDoS, 비인가 접근 자동 탐지
- `stats.py` — IP별, 시간대별, 심각도별 통계 분석
- `reporter.py` — JSON/텍스트 형식 분석 리포트 생성

**3CX 시나리오 연계**:
- Sysmon 로그에서 DLL 사이드로딩 이벤트(ffmpeg.dll) 파싱
- Proxy 로그에서 C2 도메인 접속 기록 추출
- 비정상 DLL 로드 및 의심스러운 외부 통신 패턴 탐지

**테스트**: 54개 단위 테스트 (pytest)

---

### 4.2 Mini-SIEM (상관분석 엔진)

**역할**: 정규화된 로그 이벤트에 Sigma 형식 탐지 룰을 적용하여 상관분석 및 알림 생성

**아키텍처**:
```
  로그 소스    ┌──────────┐    ┌────────────┐    ┌──────────┐
  ──────────→ │Collector │───→│Correlator  │───→│ Alerter  │
              │(수집/정규화)│    │(룰 매칭/상관)│    │(알림 발생) │
              └──────────┘    └──────┬─────┘    └──────────┘
                                     │
                              ┌──────┴─────┐
                              │   Rules    │
                              │ (8종 YAML) │
                              └────────────┘
```

**탐지 룰 목록** (8종):
| 룰 파일 | 탐지 대상 | 3CX 연관 |
|---------|----------|---------|
| `dll_sideloading.yml` | DLL 사이드로딩 패턴 | ffmpeg.dll 로드 탐지 |
| `supply_chain_c2.yml` | 공급망 공격 C2 통신 | 클라우드 위장 도메인 탐지 |
| `sleep_timer_activation.yml` | 슬립 타이머 활성화 | 7일 대기 후 활성화 패턴 |
| `data_exfiltration.yml` | 데이터 유출 | C2 채널 데이터 전송 |
| `brute_force.yml` | 브루트포스 공격 | 범용 탐지 |
| `port_scan.yml` | 포트 스캔 | 범용 탐지 |
| `account_enum.yml` | 계정 열거 | 범용 탐지 |
| `lateral_movement.yml` | 횡적 이동 | 범용 탐지 |

**주요 모듈**:
- `collector.py` — 멀티소스 로그 수집 및 NormalizedEvent 변환
- `correlator.py` — 시간 윈도우 기반 상관분석, Sigma 룰 매칭
- `rules.py` — YAML 탐지 룰 로더 및 파서
- `alerter.py` — 콘솔/파일/DB 멀티 알림 출력
- `store.py` — SQLite 기반 이벤트 저장소

**테스트**: 33개 단위 테스트 (pytest)

---

### 4.3 Threat Intelligence Platform (위협 인텔리전스)

**역할**: 3CX 공격의 실제 IOC를 데이터베이스로 관리하고, 조회, STIX 2.1 내보내기 기능 제공

**아키텍처**:
```
                       ┌─────────────────┐
                       │  Flask Web UI   │ ← 브라우저 (localhost:5000)
                       │  (templates/)   │
                       └────────┬────────┘
                                │
  CLI (cli.py)──────┐  ┌───────┴────────┐  ┌──────────────┐
                    ├──→│    app.py      │──→│  SQLite DB   │
  REST API ────────┘  │  (Flask Routes) │  │  (IOC 저장)   │
                      └───────┬────────┘  └──────────────┘
                              │
                      ┌───────┴────────┐
                      │ stix_export.py │
                      │ STIX 2.1 JSON  │
                      │ + ThreatActor  │
                      └────────────────┘
```

**수록된 3CX IOC** (28개):
- 파일 해시 4건 (SHA256) — ffmpeg.dll, d3dcompiler_47.dll, MSI 설치파일 2종
- C2 도메인 21건 — 클라우드 서비스 위장 도메인
- GitHub URL 3건 — ICO 파일 C2 주소 추출용

**STIX 2.1 내보내기**:
- Indicator 객체 (IOC별)
- ThreatActor 객체 (Lazarus Group)
- Relationship 객체 (Indicator → indicates → ThreatActor)

**인터페이스**: Flask 웹 UI + REST API + CLI 3중 인터페이스

**테스트**: 45개 단위 테스트 (pytest)

---

### 4.4 SOC Dashboard (보안관제 대시보드)

**역할**: 3CX 공급망 공격 대응 현황을 실시간으로 시각화하는 싱글 페이지 대시보드

**주요 화면 구성**:
```
┌─────────────────────────────────────────────────────────────┐
│  3CX Supply Chain Attack - SOC Dashboard                    │
│  Incident: INC-2023-0329 | Status: Active                   │
├──────────┬──────────┬──────────┬──────────┬─────────────────┤
│ Critical │  High    │  Medium  │   Low    │  Total Events   │
│    3     │    5     │    4     │    2     │     245         │
├──────────┴──────────┴──────────┴──────────┴─────────────────┤
│                                                             │
│  [24시간 이벤트 타임라인 차트]                                  │
│                                                             │
├─────────────────────────────┬───────────────────────────────┤
│  Kill Chain 시각화           │  MITRE ATT&CK 매핑 테이블      │
│  7단계 (Recon→Actions)      │  10개 기법 커버리지             │
├─────────────────────────────┼───────────────────────────────┤
│  최근 위협 목록              │  C2 네트워크 토폴로지           │
│  (실시간 갱신)               │  (Canvas 그래프)              │
├─────────────────────────────┴───────────────────────────────┤
│  보안 장비 상태 (5초 간격 갱신)                                │
│  Firewall ● | SIEM ● | EDR ● | NAC ● | WAF ●              │
└─────────────────────────────────────────────────────────────┘
```

**기술적 특징**:
- 순수 HTML5/CSS3/JavaScript — 외부 의존성 없음 (Canvas API 직접 구현)
- 반응형 디자인
- 5초 간격 자동 갱신 시뮬레이션
- SecureTech Corp 시나리오 데이터 기반 (17개 타임라인 이벤트, 6개 알림)

---

### 4.5 Incident Response Tool (인시던트 대응 도구)

**역할**: 인시던트 티켓 관리, YAML 대응 플레이북 실행, 타임라인 기록, 리포트 생성

**아키텍처**:
```
  CLI (cli.py)
      │
      ├── list / show / create / assign / status
      │       └→ models.py → db.py (SQLite)
      │
      ├── playbook-show / playbook-run
      │       └→ playbook.py → playbooks/*.yaml
      │
      ├── timeline
      │       └→ timeline.py → 이벤트 기록
      │
      └── report
              └→ report.py → Markdown 보고서
```

**대응 플레이북** (5종):
| 플레이북 | 설명 | 단계 수 |
|---------|------|--------|
| `supply_chain_attack.yaml` | **3CX 공급망 공격 대응** (핵심) | 19단계, 6단계 |
| `brute_force.yaml` | 브루트포스 공격 대응 | — |
| `malware.yaml` | 말웨어 감염 대응 | — |
| `phishing.yaml` | 피싱 공격 대응 | — |
| `ddos.yaml` | DDoS 공격 대응 | — |

**supply_chain_attack.yaml 대응 절차** (6 Phase, 19 Steps):
1. **Detection** (탐지): EDR 알림 확인, IOC 해시 TI 조회
2. **Analysis** (분석): DLL 사이드로딩 분석, 감염 범위 파악, C2 도메인 분석
3. **Containment** (격리): 감염 호스트 네트워크 격리, C2 도메인 방화벽 차단, 감염 소프트웨어 제거
4. **Eradication** (제거): 포렌식 이미지 수집, 자격증명 유출 확인, 전사 패스워드 리셋
5. **Recovery** (복구): 클린 이미지 재설치, 대체 소프트웨어 배포, 모니터링 강화
6. **Post-Incident** (사후): 인시던트 리포트 작성, KISA 침해사고 신고

**시드 데이터**: INC-2023-0329 인시던트 (16개 타임라인 이벤트 포함)

---

## 5. 도구 간 데이터 흐름

### 5.1 통합 시나리오 데이터 (shared/)

5개 도구가 동일한 시나리오를 참조할 수 있도록 `shared/` 디렉토리에 통합 데이터를 구성했습니다.

```
shared/
├── scenario.json          ← 시나리오 메타데이터 (C0057, Lazarus Group, SecureTech Corp)
├── network_topology.json  ← SecureTech Corp 네트워크 구조
├── iocs.json              ← 실제 3CX IOC 28건 (해시, 도메인, URL)
├── timeline.json          ← 8단계 공격 타임라인 (상세 이벤트 포함)
├── logs/
│   ├── sysmon.log         ← Sysmon 이벤트 118건 (DLL 로드, 프로세스 생성 등)
│   ├── proxy.log          ← Squid 프록시 로그 94건 (C2 도메인 접속 기록)
│   ├── firewall.log       ← Palo Alto 방화벽 로그 64건 (트래픽 허용/차단)
│   └── edr_alerts.json    ← EDR 알림 7건 (CrowdStrike Falcon 형식)
└── README.md
```

### 5.2 End-to-End 파이프라인

```
  ┌─────────┐     ┌──────────┐     ┌───────────┐     ┌───────────┐     ┌──────────┐
  │ shared/ │     │   Log    │     │  Mini-    │     │  Threat   │     │   SOC    │
  │  logs/  │────→│ Analyzer │────→│  SIEM     │←───→│  Intel    │────→│Dashboard │
  │(원시로그)│     │(파싱/탐지)│     │(상관분석)  │     │ Platform  │     │(시각화)   │
  └─────────┘     └──────────┘     └─────┬─────┘     └───────────┘     └──────────┘
                                         │
                                         ▼
                                  ┌────────────┐
                                  │ Incident   │
                                  │ Response   │
                                  │ Tool       │
                                  │(티켓/플레이북)│
                                  └────────────┘
```

**흐름 설명**:
1. `shared/logs/`의 원시 로그를 **Log Analyzer**가 파싱하여 정규화된 이벤트 생성
2. 정규화된 이벤트를 **Mini-SIEM**이 수집하여 8종 탐지 룰로 상관분석
3. 탐지된 IOC를 **Threat Intel Platform**에서 조회하여 3CX 공격 여부 확인
4. 전체 대응 현황을 **SOC Dashboard**에서 실시간 시각화
5. 인시던트가 확인되면 **Incident Response Tool**로 티켓 생성, 플레이북 실행, 리포트 작성

---

## 6. 프로젝트 구조

```
incident-response-portfolio/
├── README.md                    ← 프로젝트 개요 (포트폴리오용)
├── PROJECT_DESCRIPTION.md       ← 프로젝트 설명서 (현재 파일)
├── USER_GUIDE.md                ← 사용자 가이드
│
├── shared/                      ← 통합 시나리오 데이터
│   ├── scenario.json
│   ├── network_topology.json
│   ├── iocs.json
│   ├── timeline.json
│   ├── logs/
│   │   ├── sysmon.log           (118건)
│   │   ├── proxy.log            (94건)
│   │   ├── firewall.log         (64건)
│   │   └── edr_alerts.json      (7건)
│   └── README.md
│
├── log-analyzer/                ← 도구 1: 로그 분석기
│   ├── log_analyzer/
│   │   ├── parsers.py           # 7종 파서
│   │   ├── detector.py          # 이상 탐지
│   │   ├── stats.py             # 통계 분석
│   │   └── reporter.py          # 리포트 생성
│   ├── samples/                 # 샘플 로그
│   └── tests/                   # 54개 테스트
│
├── mini-siem/                   ← 도구 2: SIEM 엔진
│   ├── siem/
│   │   ├── collector.py         # 로그 수집/정규화
│   │   ├── correlator.py        # 상관분석
│   │   ├── rules.py             # 룰 로더
│   │   ├── alerter.py           # 알림 출력
│   │   └── store.py             # 이벤트 저장소
│   ├── rules/                   # 8종 탐지 룰
│   ├── samples/                 # 샘플 이벤트
│   └── tests/                   # 33개 테스트
│
├── threat-intel-platform/       ← 도구 3: 위협 인텔리전스
│   ├── app.py                   # Flask 웹 앱
│   ├── cli.py                   # CLI 인터페이스
│   ├── models.py                # IOC 데이터 모델
│   ├── stix_export.py           # STIX 2.1 내보내기
│   ├── sample_data.py           # 3CX IOC 시드 (28건)
│   ├── templates/               # Flask 웹 UI
│   └── tests/                   # 45개 테스트
│
├── soc-dashboard/               ← 도구 4: SOC 대시보드
│   ├── index.html               # 싱글 페이지 (37KB)
│   └── data/sample-data.json    # SecureTech Corp 시나리오 데이터
│
├── incident-response-tool/      ← 도구 5: 인시던트 대응
│   ├── ir_tool/
│   │   ├── cli.py               # CLI 커맨드
│   │   ├── models.py            # 인시던트 모델
│   │   ├── playbook.py          # 플레이북 엔진
│   │   ├── report.py            # 보고서 생성
│   │   └── timeline.py          # 타임라인 기록
│   ├── playbooks/               # 5종 YAML 플레이북
│   ├── sample_data/seed.py      # 3CX 인시던트 시드
│   └── tests/
│
├── analysis/                    ← 단계별 대응 분석 문서 (6편)
│   ├── 01_detection.md
│   ├── 02_analysis.md
│   ├── 03_containment.md
│   ├── 04_eradication.md
│   ├── 05_recovery.md
│   └── 06_lessons_learned.md
│
├── artifacts/                   ← 분석 아티팩트 (로그/네트워크/메모리/악성코드)
├── ioc/                         ← IOC 보고서
├── report/                      ← 최종 인시던트 보고서
├── scenario/                    ← 공격 시나리오 문서
├── timeline/                    ← 공격 타임라인
└── tools/                       ← 사용 도구 목록
```

---

## 7. 테스트

```bash
# 전체 테스트 실행
cd log-analyzer && python -m pytest tests/ -v     # 54 tests
cd ../mini-siem && python -m pytest tests/ -v     # 33 tests
cd ../threat-intel-platform && python -m pytest tests/ -v  # 45 tests
```

총 **132개 단위 테스트**로 각 도구의 핵심 기능을 검증합니다.

---

## 8. 면책사항

- 본 포트폴리오의 모든 시나리오는 **교육 및 역량 시연 목적**으로 작성되었습니다.
- SecureTech Corp 및 관련 IP 주소, 내부 도메인은 **가상**입니다.
- 실제 공격 기법의 악용을 의도하지 않습니다.
- IOC 데이터는 Mandiant, CrowdStrike, SentinelOne, Volexity, CISA에서 **공개된 보안 보고서**를 참조했습니다.
- 라이선스: MIT License
