# 보안관제 포트폴리오: 3CX 공급망 공격 (2023) 분석 및 대응

## 프로젝트 소개

본 프로젝트는 2023년 발생한 **3CX 소프트웨어 공급망 공격(MITRE ATT&CK Campaign C0057)**을 모델로 한 보안관제 포트폴리오입니다. 북한 Lazarus 그룹(UNC4736 / LABYRINTH CHOLLIMA)이 수행한 이 공격은 Mandiant에 의해 **사상 최초의 연쇄 소프트웨어 공급망 공격(cascaded software supply chain compromise)**으로 명명되었으며, X_TRADER 감염을 시작으로 3CX 빌드 서버를 침투하고 60만 고객에게 백도어가 포함된 소프트웨어를 배포한 사건입니다.

이 포트폴리오는 가상 기업 **SecureTech Corp**의 보안관제센터(SOC) 관점에서, 3CX 공급망 공격의 감염 탐지부터 KISA 신고까지의 전체 인시던트 대응 과정을 **5개의 보안 도구**로 End-to-End 시뮬레이션합니다. 로그 분석, SIEM 상관분석, 위협 인텔리전스 조회, SOC 대시보드 모니터링, 인시던트 티켓 관리 및 플레이북 실행의 전 과정을 직접 체험할 수 있습니다.

각 도구는 독립적으로 동작하면서도 하나의 시나리오로 연결되며, 실제 SOC 운영 환경의 워크플로우를 재현합니다.

---

## 실제 사례 요약

### 3CX 공급망 공격이란?

3CX는 전 세계 60만 고객, 1,200만 일일 사용자를 보유한 VoIP/PBX 소프트웨어 기업입니다. 2023년 3월, 3CX의 공식 데스크톱 앱(3CXDesktopApp)이 북한 Lazarus 그룹에 의해 백도어가 삽입된 채 고객에게 배포된 사건이 발생했습니다.

### 공격 체인

```
X_TRADER 감염 (Trading Technologies)
        │
        ▼
3CX 직원 PC 감염 → 3CX 빌드 서버 침투
        │
        ▼
3CXDesktopApp에 백도어 삽입 (DLL 사이드로딩)
        │
        ├─→ ffmpeg.dll (악성 DLL 사이드로딩)
        ├─→ d3dcompiler_47.dll (암호화 페이로드)
        ├─→ GitHub ICO 파일에서 C2 주소 추출
        └─→ VEILEDSIGNAL 백도어 실행
                │
                ▼
        60만 고객에게 배포 (정상 업데이트 채널)
```

### 위협 행위자

- **그룹명**: Lazarus Group (UNC4736 / LABYRINTH CHOLLIMA)
- **국가**: 북한 (DPRK)
- **MITRE ATT&CK**: Campaign C0057
- **최초 탐지**: 2023년 3월 29일 (CrowdStrike Falcon)

### 주요 참고 보고서

| 출처 | 보고서 | 내용 |
|------|--------|------|
| Mandiant (Google) | 3CX Software Supply Chain Compromise | 연쇄 공급망 공격 분석, X_TRADER → 3CX 체인 규명 |
| CrowdStrike | LABYRINTH CHOLLIMA 분석 | 최초 탐지, Lazarus Group 귀인 |
| SentinelOne | SmoothOperator 보고서 | DLL 사이드로딩 메커니즘 상세 분석 |
| Volexity | ICONIC Incident 보고서 | C2 인프라 및 VEILEDSIGNAL 분석 |
| CISA | Alert AA23-089A | 미국 사이버보안국 공급망 공격 권고 |
| MITRE ATT&CK | Campaign C0057 | 공격 기법 TTP 체계적 분류 |

---

## 아키텍처 다이어그램

```
[감염 PC]           [로그 수집]          [로그 분석 도구]        [SIEM 상관분석]
 DESKTOP-SEC042  →  syslog/EDR 로그  →  log-analyzer       →  mini-siem
 외 11대                                (파싱/이상탐지)         (룰 기반 탐지)
                                                                    │
                                                                    ▼
[SOC 대시보드]    ←  [위협 인텔리전스]  ←  [IOC 매칭]
 soc-dashboard       threat-intel-        3CX IOC DB
 (실시간 모니터링)    platform             (해시/도메인/IP)
                                                                    │
                                                                    ▼
                                        [인시던트 대응 도구]  →  [리포트]
                                         incident-response-      인시던트 보고서
                                         tool (티켓/플레이북)     KISA 신고
```

---

## 프로젝트 구조

```
incident-response-portfolio/
├── README.md                          ← 프로젝트 개요 (현재 파일)
├── shared/                            ← 통합 시나리오 데이터
├── log-analyzer/                      ← 로그 파싱 및 이상 탐지 도구
│   ├── log_analyzer/                  # 파서, 탐지 엔진, 리포터
│   ├── samples/                       # 샘플 로그 (auth, access, iptables, syslog)
│   └── tests/
├── mini-siem/                         ← SIEM 상관분석 및 알림
│   ├── siem/                          # 수집기, 상관분석, 알림 엔진
│   ├── rules/                         # Sigma 형식 탐지 룰
│   └── samples/
├── threat-intel-platform/             ← IOC 관리 및 STIX 내보내기
│   ├── app.py                         # Flask 웹 UI + REST API
│   ├── models.py                      # IOC 데이터베이스 모델
│   ├── stix_export.py                 # STIX 2.1 내보내기
│   └── templates/
├── soc-dashboard/                     ← 실시간 SOC 모니터링 대시보드
│   ├── index.html                     # 싱글 페이지 대시보드
│   └── data/                          # 샘플 보안 이벤트 데이터
├── incident-response-tool/            ← 인시던트 티켓 및 플레이북 관리
│   ├── ir_tool/                       # CLI, 모델, 플레이북 엔진, 타임라인
│   ├── playbooks/                     # YAML 대응 플레이북 (5종)
│   └── sample_data/                   # 3CX 시나리오 시드 데이터
├── scenario/                          ← 공격 시나리오 문서
├── analysis/                          ← 단계별 대응 분석 문서
├── artifacts/                         ← 로그, 네트워크, 메모리, 악성코드 분석
├── timeline/                          ← 공격 타임라인
├── ioc/                               ← 침해지표(IOC) 보고서
├── report/                            ← 최종 인시던트 보고서
└── tools/                             ← 사용 도구 목록
```

---

## 각 도구 소개

### 1. Log Analyzer (로그 분석 도구)

> 다양한 보안 로그를 파싱하고 이상 징후를 자동 탐지하는 CLI 도구

- **기술스택**: Python 3 (표준 라이브러리)
- **주요 기능**:
  - Syslog, Apache/Nginx, iptables, auth.log 멀티 파서
  - 브루트포스 / 포트 스캔 / DDoS / 비인가 접근 자동 탐지
  - IP별/시간대별/심각도별 통계 분석
  - JSON/텍스트 리포트 생성
- **MITRE 커버리지**: T1110 (Brute Force), T1046 (Network Service Discovery), T1498 (Network DoS)

### 2. Mini-SIEM (상관분석 엔진)

> Sigma 형식 룰 기반의 보안 이벤트 상관분석 및 알림 시스템

- **기술스택**: Python 3, SQLite, PyYAML
- **주요 기능**:
  - 로그 수집 및 정규화 (NormalizedEvent)
  - YAML 기반 Sigma 형식 탐지 룰 엔진
  - 시간 윈도우 기반 상관분석
  - 콘솔/파일/DB 멀티 알림
- **MITRE 커버리지**: T1110 (Brute Force), T1046 (Network Service Discovery), T1021 (Remote Services)

### 3. Threat Intelligence Platform (위협 인텔리전스)

> IOC를 수집, 관리, 조회하고 STIX 2.1으로 내보내는 TI 플랫폼

- **기술스택**: Python 3, Flask, SQLite
- **주요 기능**:
  - IP/도메인/해시/URL/이메일 IOC 데이터베이스
  - 키워드/유형/심각도/소스별 검색 및 필터링
  - STIX 2.1 JSON 번들 내보내기
  - Flask 웹 UI + REST API + CLI
- **MITRE 커버리지**: T1071 (Application Layer Protocol), T1573 (Encrypted Channel), T1105 (Ingress Tool Transfer)

### 4. SOC Dashboard (보안관제 대시보드)

> 실시간 위협 모니터링 및 보안 이벤트 시각화 대시보드

- **기술스택**: HTML5, CSS3, JavaScript, Chart.js
- **주요 기능**:
  - 위협 등급별 실시간 카운트 (Critical/High/Medium/Low)
  - 24시간 이벤트 타임라인 차트
  - 최근 위협 목록 및 네트워크 트래픽 현황
  - 보안 장비 상태 모니터링 (5초 간격 갱신)
- **MITRE 커버리지**: 전체 탐지 현황 시각화

### 5. Incident Response Tool (인시던트 대응 도구)

> 인시던트 티켓 관리 및 YAML 기반 플레이북 실행 CLI 도구

- **기술스택**: Python 3, SQLite, PyYAML
- **주요 기능**:
  - 인시던트 티켓 CRUD (생성/조회/상태/배정)
  - 5종 대응 플레이북 (공급망 공격, 브루트포스, 말웨어, 피싱, DDoS)
  - 단계별 플레이북 실행 및 진행 추적
  - 타임라인 기록 및 Markdown 리포트 생성
- **MITRE 커버리지**: T1195.002 (Supply Chain Compromise), T1574.002 (DLL Side-Loading), T1140 (Deobfuscate/Decode)

---

## 빠른 시작 (Quick Start)

전체 파이프라인을 순서대로 실행하여 3CX 공급망 공격 대응 시나리오를 체험합니다.

### Step 1: 로그 분석

```bash
cd incident-response-portfolio/log-analyzer
python -m log_analyzer samples/auth.log samples/access.log samples/iptables.log samples/syslog.log
```

### Step 2: SIEM 상관분석

```bash
cd ../mini-siem
pip install pyyaml
python -m siem run samples/auth_bruteforce.log samples/firewall.log samples/mixed_events.csv \
  --rules rules/ --alert-log alerts.jsonl
```

### Step 3: 위협 인텔리전스 조회

```bash
cd ../threat-intel-platform
pip install -r requirements.txt
python cli.py init --sample
python cli.py search "3CX"
python app.py  # http://localhost:5000
```

### Step 4: SOC 대시보드 확인

```bash
cd ../soc-dashboard
python3 -m http.server 8080
# 브라우저에서 http://localhost:8080 접속
```

### Step 5: 인시던트 대응

```bash
cd ../incident-response-tool
pip install -r requirements.txt
python sample_data/seed.py
python -m ir_tool.cli list
python -m ir_tool.cli show 1          # 3CX 인시던트 상세
python -m ir_tool.cli timeline 1      # 대응 타임라인
python -m ir_tool.cli playbook-show supply_chain_attack  # 플레이북
python -m ir_tool.cli report 1        # 대응 리포트
```

---

## 기술 스택

| 분류 | 기술 |
|------|------|
| 언어 | Python 3 |
| 웹 프레임워크 | Flask |
| 데이터베이스 | SQLite3 |
| 프론트엔드 | HTML5, CSS3, JavaScript (ES5+) |
| 차트 | Chart.js 4.4.1 |
| 데이터 형식 | YAML, JSON, STIX 2.1 |
| 탐지 룰 | Sigma 형식 (YAML) |
| 테스트 | pytest |

---

## MITRE ATT&CK 매핑

3CX 공급망 공격(C0057)에서 사용된 주요 기법과 본 포트폴리오 도구의 탐지/대응 커버리지:

| 기술 ID | 기술명 | 탐지 도구 | 설명 |
|---------|--------|-----------|------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Incident Response Tool | 공급망을 통한 악성 소프트웨어 배포 |
| T1574.002 | Hijack Execution Flow: DLL Side-Loading | Log Analyzer, Mini-SIEM | ffmpeg.dll 사이드로딩으로 악성 페이로드 실행 |
| T1573.002 | Encrypted Channel: Asymmetric Cryptography | Threat Intel Platform | C2 통신 암호화 |
| T1071.001 | Application Layer Protocol: Web Protocols | Mini-SIEM, Threat Intel Platform | HTTPS 기반 C2 통신 |
| T1140 | Deobfuscate/Decode Files or Information | Log Analyzer | d3dcompiler_47.dll 내 암호화 페이로드 복호화 |
| T1553.002 | Subvert Trust Controls: Code Signing | Threat Intel Platform | 유효한 코드 서명을 가진 악성 DLL |
| T1082 | System Information Discovery | Mini-SIEM | 감염 시스템 정보 수집 |
| T1033 | System Owner/User Discovery | Mini-SIEM | 사용자 정보 수집 |
| T1005 | Data from Local System | Incident Response Tool | 로컬 데이터(자격증명 등) 수집 |
| T1110 | Brute Force | Log Analyzer, Mini-SIEM | 브루트포스 공격 탐지 (추가 시나리오) |
| T1046 | Network Service Discovery | Log Analyzer, Mini-SIEM | 포트 스캔 탐지 (추가 시나리오) |
| T1021 | Remote Services | Mini-SIEM | 횡적 이동 탐지 (추가 시나리오) |

---

## 시뮬레이션 대응 타임라인 (SecureTech Corp, 2023-03-29)

| 시각 | 단계 | 활동 | 담당 |
|------|------|------|------|
| 10:30 | 탐지 | EDR(CrowdStrike Falcon)이 DESKTOP-SEC042에서 ffmpeg.dll 비정상 행위 탐지 | EDR |
| 10:35 | 탐지 | SOC L1 알림 확인, INC-2023-0329 생성 (critical) | SOC L1 |
| 10:40 | 분석 | SOC L2 DLL 사이드로딩 패턴 분석 시작 | SOC L2 |
| 10:50 | 분석 | TI팀 IOC 조회 → 3CX 공급망 공격 IOC 매칭 확인 | TI팀 |
| 11:00 | 분석 | CISO 보고, 전사 3CX 사용 현황 파악 (12대 감염) | CISO |
| 11:15 | 격리 | 감염 PC 12대 네트워크 격리 (NAC 정책) | 인프라팀 |
| 11:30 | 격리 | C2 도메인 21개 방화벽/DNS 차단 | 인프라팀 |
| 11:45 | 격리 | 3CX 앱 전사 강제 제거 (SCCM) | 인프라팀 |
| 12:00 | 제거 | 감염 PC 포렌식 이미지 수집 시작 | DFIR팀 |
| 12:30 | 제거 | 브라우저 자격증명 유출 여부 확인 | DFIR팀 |
| 13:00 | 제거 | 전사 패스워드 리셋 (감염 PC 사용자) | 보안팀 |
| 13:30 | 제거 | AD 로그 감사 (비인가 접근 확인) | 보안팀 |
| 14:00 | 복구 | 클린 이미지로 PC 재설치 시작 | 인프라팀 |
| 14:30 | 복구 | 3CX 대체 솔루션(Microsoft Teams) 검토/배포 | 인프라팀 |
| 15:00 | 사후 | 인시던트 리포트 작성 완료 | DFIR팀 |
| 15:30 | 사후 | KISA 침해사고 신고 | CISO |

---

## 참고 자료

- **Mandiant (Google Cloud Blog)**: "3CX Software Supply Chain Compromise Initiated by a Prior Software Supply Chain Compromise" - 연쇄 공급망 공격 최초 규명
- **CrowdStrike**: "CrowdStrike Falcon Platform Detects and Prevents Active Intrusion Campaign Targeting 3CXDesktopApp Customers" - LABYRINTH CHOLLIMA 분석
- **SentinelOne**: "SmoothOperator | Ongoing Campaign Trojanizes 3CXDesktopApp in Supply Chain Attack" - DLL 사이드로딩 메커니즘 분석
- **Volexity**: "3CX Supply Chain Compromise Leads to ICONIC Incident" - C2 인프라 및 VEILEDSIGNAL 분석
- **CISA**: Alert AA23-089A "Supply Chain Attack Against 3CXDesktopApp" - 미국 사이버보안국 공급망 공격 권고
- **MITRE ATT&CK**: Campaign C0057 "3CX Compromise" - 공격 기법 TTP 분류

---

## 라이선스

MIT License

---

> **면책사항**: 본 포트폴리오의 모든 시나리오는 교육 및 역량 시연 목적으로 작성되었습니다.
> SecureTech Corp 및 관련 IP 주소, 도메인은 가상입니다.
> 실제 공격 기법의 악용을 의도하지 않으며, IOC 데이터는 공개된 보안 보고서를 참조했습니다.
