# 보안관제 포트폴리오 - Operation Dark Pipeline

> **A사 공급망 웹서버 침해사고**를 하나의 통합 시나리오로 구성하고,
> 5개 보안 도구를 활용하여 **탐지 → 분석 → 대응**까지의 End-to-End 파이프라인을 시연하는
> 보안관제(SOC) 실무 역량 포트폴리오입니다.

---

## 시나리오 요약

**Operation Dark Pipeline**은 금전 목적의 동유럽 사이버 범죄 그룹 "DarkPipeline"이 A사의 공급망 웹서버를 침해한 가상 시나리오입니다. 공격자는 외부 정찰(09:00) 후 SSH 브루트포스(09:30)로 초기 침투에 성공하고, 웹셸과 crontab 백도어/ld.so.preload 루트킷으로 거점을 확보(10:15)한 뒤, 내부 이동(10:45)을 통해 DB 서버에서 약 145,000건의 고객 레코드(15MB)를 C2 서버로 유출(11:30)했습니다.

SOC L1 분석관이 SIEM 알림을 통해 사고를 인지(12:00)한 후, 인시던트 티켓 생성 → 로그 상관분석 → IOC 조회 → 네트워크 격리 → 포렌식 수집 → 위협 제거 → 서비스 복구까지 약 3시간에 걸친 체계적인 대응 과정(PB-APT-001 플레이북)을 수행했습니다.

| 항목 | 내용 |
|------|------|
| **인시던트 ID** | INC-2024-0042 |
| **위협 그룹** | DarkPipeline (가상) |
| **공격 대상** | web-srv-01 (10.0.0.10, DMZ) |
| **유출 소스** | db-srv-01 (172.16.1.100, 내부) |
| **공격자 IP** | 45.33.32.156, 185.220.101.42 |
| **C2 서버** | 103.224.182.251, 91.219.237.88 |
| **대응 프레임워크** | NIST SP 800-61 Rev.2 |
| **플레이북** | PB-APT-001 (APT 침해사고 대응) |

---

## 아키텍처 다이어그램

```
  ┌─────────────────────────────────────────────────────────────────────┐
  │                    Operation Dark Pipeline                         │
  │                   통합 시나리오 데이터 흐름                           │
  └─────────────────────────────────────────────────────────────────────┘

  shared/logs/                     ① 로그 분석
  (auth.log, access.log,     ───→  log-analyzer/
   syslog.log, iptables.log)       - 로그 파싱 및 정규화
                                   - 이상 징후 탐지
                                   - 통계 분석 리포트
                                          │
                                          ▼
                                   ② SIEM 상관분석
                                   mini-siem/
                                   - 이벤트 수집/저장
                                   - 탐지 룰 매칭
                                   - 알림 생성
                                          │
                                          ▼
                                   ③ 위협 인텔리전스
                                   threat-intel-platform/
                                   - IOC 조회/매칭
                                   - 위협 그룹 식별
                                   - STIX 2.1 내보내기
                                          │
                                          ▼
                                   ④ SOC 대시보드
                                   soc-dashboard/
                                   - 실시간 위협 현황
                                   - 이벤트 타임라인
                                   - 시스템 상태 모니터
                                          │
                                          ▼
                                   ⑤ 인시던트 대응
                                   incident-response-tool/
                                   - 티켓 생성/관리
                                   - 플레이북 실행
                                   - 타임라인 기록
                                   - 대응 리포트 생성
```

---

## 프로젝트 구조

```
incident-response-portfolio/
├── README.md                          # 프로젝트 개요 (현재 파일)
├── shared/                            # 통합 시나리오 공유 데이터
│   └── logs/                          # Operation Dark Pipeline 로그 파일
│       ├── auth.log                   # SSH 인증 로그
│       ├── access.log                 # Apache 웹 액세스 로그
│       ├── syslog.log                 # 시스템 로그
│       └── iptables.log               # 방화벽 로그
│
├── log-analyzer/                      # ① 보안 로그 분석 도구
├── mini-siem/                         # ② 미니 SIEM 시스템
├── threat-intel-platform/             # ③ 위협 인텔리전스 플랫폼
├── soc-dashboard/                     # ④ SOC 대시보드
├── incident-response-tool/            # ⑤ 인시던트 대응 도구
│
├── scenario/                          # 시나리오 상세 문서
├── analysis/                          # 대응 단계별 분석 (6단계)
├── artifacts/                         # 포렌식 아티팩트
├── timeline/                          # 공격 타임라인
├── ioc/                               # 침해지표(IOC) 보고서
├── report/                            # 최종 인시던트 보고서
└── tools/                             # 사용 도구 가이드
```

---

## 도구 소개

### ① Log Analyzer — 보안 로그 분석 도구

SSH 브루트포스, 포트 스캔, 웹 공격 등 보안 이벤트를 로그에서 탐지하는 Python CLI 도구

| 기술 스택 | Python 3, 정규표현식 |
|-----------|---------------------|
| **주요 기능** | Syslog/Apache/iptables/auth.log 파싱, 브루트포스/포트스캔/DDoS 이상 탐지, IP/시간대별 통계 분석, JSON/텍스트 리포트 |

### ② Mini-SIEM — 보안 이벤트 관리 시스템

로그를 수집·정규화하고 Sigma 형식 탐지 룰로 상관분석하여 보안 알림을 생성하는 미니 SIEM

| 기술 스택 | Python 3, SQLite, YAML |
|-----------|------------------------|
| **주요 기능** | 다중 형식 로그 수집/정규화, YAML 기반 탐지 룰 엔진, 룰 기반 상관분석, 알림 생성/저장/조회 |

### ③ Threat Intelligence Platform — 위협 인텔리전스 플랫폼

IOC(침해지표)를 등록·관리·조회하고 STIX 2.1으로 내보내는 위협 인텔리전스 플랫폼

| 기술 스택 | Python 3, Flask, SQLite, STIX 2.1 |
|-----------|-----------------------------------|
| **주요 기능** | IOC 데이터베이스(IP/도메인/해시/URL), 키워드/유형별 검색, STIX 2.1 번들 내보내기, 웹 대시보드 + CLI + REST API |

### ④ SOC Dashboard — 보안관제 대시보드

실시간 위협 현황, 이벤트 타임라인, 시스템 상태를 시각화하는 SOC 모니터링 대시보드

| 기술 스택 | HTML5, CSS3, JavaScript, Chart.js |
|-----------|-----------------------------------|
| **주요 기능** | 위협 등급별 실시간 카운트, 24시간 이벤트 추이 차트, 상위 위협 목록/네트워크 트래픽, 보안 장비 상태 모니터 |

### ⑤ Incident Response Tool — 인시던트 대응 도구

인시던트 티켓을 관리하고 YAML 기반 플레이북을 실행하며 대응 리포트를 생성하는 CLI 도구

| 기술 스택 | Python 3, SQLite, PyYAML |
|-----------|--------------------------|
| **주요 기능** | 인시던트 CRUD 및 상태 관리, YAML 플레이북 실행 엔진, 타임라인 기록/추적, Markdown 대응 리포트 자동 생성 |

---

## 빠른 시작 (Quick Start)

전체 시나리오를 순서대로 실행하여 Operation Dark Pipeline의 탐지-분석-대응 파이프라인을 체험합니다.

### Step 1: 로그 분석 — 이상 징후 탐지

```bash
cd log-analyzer

# shared/ 로그로 보안 이벤트 분석
python -m log_analyzer analyze ../shared/logs/auth.log --type auth
python -m log_analyzer analyze ../shared/logs/access.log --type apache
python -m log_analyzer analyze ../shared/logs/iptables.log --type iptables

# 전체 리포트 생성
python -m log_analyzer report ../shared/logs/ -o report.json
```

### Step 2: SIEM 상관분석 — 탐지 룰 매칭 및 알림 생성

```bash
cd mini-siem

# 로그 수집 및 이벤트 저장
python -m siem ingest ../shared/logs/auth.log --format syslog
python -m siem ingest ../shared/logs/iptables.log --format syslog

# 상관분석 실행 (브루트포스, 포트스캔, 내부이동 룰)
python -m siem correlate

# 알림 확인
python -m siem alerts
```

### Step 3: 위협 인텔리전스 — IOC 조회

```bash
cd threat-intel-platform

# DB 초기화 및 샘플 IOC 로드
python cli.py init --sample

# Operation Dark Pipeline IOC 조회
python cli.py search 45.33.32.156       # 공격자 IP
python cli.py search 103.224.182.251    # C2 서버
python cli.py search DarkPipeline       # 위협 그룹

# STIX 2.1 내보내기
python cli.py export --format stix
```

### Step 4: SOC 대시보드 — 실시간 현황 확인

```bash
cd soc-dashboard

# 로컬 웹 서버 실행
python3 -m http.server 8080

# 브라우저에서 http://localhost:8080 접속
# 위협 등급별 현황, 이벤트 타임라인, 시스템 상태 확인
```

### Step 5: 인시던트 대응 — 티켓 생성 및 플레이북 실행

```bash
cd incident-response-tool

# Operation Dark Pipeline 샘플 데이터 생성
python sample_data/seed.py

# 인시던트 목록 확인
python -m ir_tool.cli list

# 인시던트 상세 조회
python -m ir_tool.cli show 1

# 타임라인 확인 (전체 대응 과정)
python -m ir_tool.cli timeline 1

# APT 대응 플레이북 확인
python -m ir_tool.cli playbook-show apt_compromise

# 플레이북 실행 상태 확인
python -m ir_tool.cli playbook-status 1

# 최종 대응 리포트 생성
python -m ir_tool.cli report 1 -o report_INC-2024-0042.md
```

---

## 기술 스택

| 분류 | 기술 |
|------|------|
| 언어 | Python 3 |
| 웹 프레임워크 | Flask |
| 데이터베이스 | SQLite |
| 프론트엔드 | HTML5, CSS3, JavaScript (ES5+) |
| 차트 | Chart.js |
| 데이터 형식 | YAML, JSON, STIX 2.1 |
| 로그 파싱 | 정규표현식 (re) |
| 테스트 | pytest |

---

## MITRE ATT&CK 매핑

| Tactic | Technique | ID | 시나리오 적용 |
|--------|-----------|-----|--------------|
| Reconnaissance | Active Scanning | T1595 | 포트 스캔 (22, 80, 443, 3306) |
| Credential Access | Brute Force | T1110 | SSH 브루트포스 (deploy 계정) |
| Execution | Unix Shell | T1059.004 | 명령어 실행 및 데이터 수집 |
| Persistence | Web Shell | T1505.003 | shell.php 웹셸 설치 |
| Persistence | Cron | T1053.003 | crontab 백도어 등록 |
| Persistence | Dynamic Linker Hijacking | T1574.006 | /etc/ld.so.preload 루트킷 |
| Lateral Movement | SSH | T1021.004 | web-srv-01 → db-srv-01 이동 |
| Privilege Escalation | Valid Accounts | T1078 | deploy 계정 sudo 권한 악용 |
| Exfiltration | Exfiltration Over C2 Channel | T1041 | 고객 DB 145K건 유출 |
| Command and Control | Web Protocols | T1071.001 | HTTPS 기반 C2 통신 |

---

## 라이선스

MIT License

---

> **면책사항**: 본 포트폴리오의 모든 시나리오, IP 주소, 도메인, 조직명은 가상입니다.
> 교육 및 역량 시연 목적으로 작성되었으며, 실제 공격 기법의 악용을 의도하지 않습니다.
