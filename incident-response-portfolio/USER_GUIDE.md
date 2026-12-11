# 사용자 가이드: 3CX 공급망 공격 보안관제 시뮬레이션

## 목차

1. [사전 요구사항](#1-사전-요구사항)
2. [설치 및 환경 구성](#2-설치-및-환경-구성)
3. [Step 1: 로그 분석 (Log Analyzer)](#3-step-1-로그-분석-log-analyzer)
4. [Step 2: SIEM 상관분석 (Mini-SIEM)](#4-step-2-siem-상관분석-mini-siem)
5. [Step 3: 위협 인텔리전스 조회 (Threat Intel Platform)](#5-step-3-위협-인텔리전스-조회-threat-intel-platform)
6. [Step 4: SOC 대시보드 모니터링 (SOC Dashboard)](#6-step-4-soc-대시보드-모니터링-soc-dashboard)
7. [Step 5: 인시던트 대응 (Incident Response Tool)](#7-step-5-인시던트-대응-incident-response-tool)
8. [통합 시나리오 데이터 설명](#8-통합-시나리오-데이터-설명)
9. [트러블슈팅](#9-트러블슈팅)

---

## 1. 사전 요구사항

### 필수 소프트웨어

| 소프트웨어 | 버전 | 용도 |
|-----------|------|------|
| Python | 3.8 이상 | 모든 백엔드 도구 실행 |
| pip | 최신 | Python 패키지 관리 |
| Git | 2.x | 저장소 클론 |
| 웹 브라우저 | Chrome / Firefox / Edge | SOC 대시보드, TI 플랫폼 UI |

### Python 패키지

| 패키지 | 대상 도구 | 비고 |
|--------|----------|------|
| `flask` | Threat Intel Platform | 웹 UI + REST API |
| `pyyaml` | Mini-SIEM, Incident Response Tool | YAML 룰/플레이북 파싱 |
| `pytest` | 전체 (테스트 실행 시) | 단위 테스트 |

> Log Analyzer와 SOC Dashboard는 **외부 패키지 없이** 표준 라이브러리만으로 동작합니다.

---

## 2. 설치 및 환경 구성

### 2.1 저장소 클론

```bash
git clone https://github.com/hcastle97/LLM_STUDY.git
cd LLM_STUDY/incident-response-portfolio
```

### 2.2 Python 가상환경 (권장)

```bash
python3 -m venv venv
source venv/bin/activate    # Linux/macOS
# venv\Scripts\activate     # Windows
```

### 2.3 의존성 설치

```bash
pip install flask pyyaml pytest
```

또는 각 도구별로 설치:

```bash
cd threat-intel-platform && pip install -r requirements.txt && cd ..
cd incident-response-tool && pip install -r requirements.txt && cd ..
```

### 2.4 디렉토리 확인

```bash
ls -la
```

다음 디렉토리가 보여야 합니다:
```
shared/  log-analyzer/  mini-siem/  threat-intel-platform/
soc-dashboard/  incident-response-tool/
```

---

## 3. Step 1: 로그 분석 (Log Analyzer)

> **목적**: 3CX 감염 PC에서 수집된 Sysmon, Proxy, 방화벽 로그를 파싱하고 이상 징후를 탐지합니다.

### 3.1 기본 실행

```bash
cd log-analyzer
```

**샘플 로그 분석** (내장 샘플):

```bash
python -m log_analyzer samples/auth.log samples/access.log samples/iptables.log samples/syslog.log
```

**3CX 시나리오 로그 분석** (shared/ 데이터):

```bash
python -m log_analyzer ../shared/logs/sysmon.log ../shared/logs/proxy.log ../shared/logs/firewall.log
```

### 3.2 출력 형식 옵션

```bash
# JSON 형식 리포트
python -m log_analyzer samples/auth.log --format json

# 텍스트 형식 리포트
python -m log_analyzer samples/auth.log --format text

# 파일 출력
python -m log_analyzer samples/auth.log --format json --output report.json
```

### 3.3 기대 출력 예시

```
=== Log Analysis Report ===
Total events parsed: 118
  - SysmonParser: 72 events
  - ProxyParser: 46 events

=== Anomaly Detection ===
[HIGH] Suspicious DLL side-loading detected
  - Process: 3CXDesktopApp.exe → ffmpeg.dll
  - Host: DESKTOP-SEC042
  - Time: 2023-03-22T14:01:30

[HIGH] Suspicious external connection
  - Domain: akamaicontainer.com
  - Source: 172.16.10.42
  - Time: 2023-03-29T09:05:10

=== Statistics ===
Top Source IPs:
  172.16.10.42: 87 events (73.7%)
  ...
```

### 3.4 테스트 실행

```bash
python -m pytest tests/ -v
```

> 54개 테스트가 모두 통과해야 합니다.

---

## 4. Step 2: SIEM 상관분석 (Mini-SIEM)

> **목적**: 정규화된 이벤트에 8종 탐지 룰을 적용하여 DLL 사이드로딩, C2 통신, 데이터 유출 등을 상관분석합니다.

### 4.1 기본 실행

```bash
cd ../mini-siem
```

**샘플 데이터로 실행**:

```bash
python -m siem run samples/auth_bruteforce.log samples/firewall.log samples/mixed_events.csv \
  --rules rules/ --alert-log alerts.jsonl
```

**3CX 시나리오 로그로 실행**:

```bash
python -m siem run ../shared/logs/sysmon.log ../shared/logs/proxy.log ../shared/logs/firewall.log \
  --rules rules/ --alert-log 3cx_alerts.jsonl
```

### 4.2 개별 룰 확인

특정 탐지 룰의 내용을 확인하려면:

```bash
cat rules/dll_sideloading.yml
```

```yaml
id: dll_sideloading
name: DLL Side-Loading Detection
description: Detects DLL side-loading patterns...
severity: high
detection:
  condition: ...
mitre:
  - T1574.002
```

### 4.3 알림 로그 확인

실행 후 생성된 알림 파일:

```bash
cat alerts.jsonl
```

```json
{"timestamp": "2023-03-29T09:05:10", "rule": "supply_chain_c2", "severity": "critical",
 "description": "C2 communication to cloud-impersonation domain detected",
 "source_ip": "172.16.10.42", "dest_domain": "akamaicontainer.com"}
```

### 4.4 적용되는 3CX 관련 룰

| 룰 | 탐지 내용 | 심각도 |
|----|----------|--------|
| `dll_sideloading` | ffmpeg.dll 등 비정상 DLL 로드 | HIGH |
| `supply_chain_c2` | 클라우드 위장 C2 도메인 통신 | CRITICAL |
| `sleep_timer_activation` | 7일 슬립 후 활성화 패턴 | HIGH |
| `data_exfiltration` | C2 채널 데이터 전송 | CRITICAL |

### 4.5 테스트 실행

```bash
python -m pytest tests/ -v
```

> 33개 테스트가 모두 통과해야 합니다.

---

## 5. Step 3: 위협 인텔리전스 조회 (Threat Intel Platform)

> **목적**: 3CX 공격의 실제 IOC(해시, 도메인, URL)를 데이터베이스에서 조회하고, STIX 2.1으로 내보냅니다.

### 5.1 초기화

```bash
cd ../threat-intel-platform
pip install -r requirements.txt
```

**데이터베이스 초기화 및 샘플 IOC 로드**:

```bash
python cli.py init --sample
```

이 명령은 SQLite DB를 생성하고 3CX 관련 IOC 28건을 등록합니다:
- SHA256 해시 4건 (ffmpeg.dll, d3dcompiler_47.dll, MSI 2종)
- C2 도메인 21건
- GitHub ICO URL 3건

### 5.2 CLI로 IOC 검색

```bash
# "3CX" 관련 IOC 검색
python cli.py search "3CX"

# 특정 해시 검색
python cli.py search "7986bbaee8940da11ce089383521ab420c443ab7b15ed42aed91fd31ce833896"

# 도메인 검색
python cli.py search "akamaicontainer.com"

# 유형별 조회
python cli.py list --type domain
python cli.py list --type hash
python cli.py list --type url
```

### 5.3 웹 UI 실행

```bash
python app.py
```

브라우저에서 `http://localhost:5000` 접속:

- **메인 페이지**: IOC 목록 (유형/심각도/소스별 필터)
- **검색**: 키워드, 유형, 심각도로 필터링
- **상세**: 각 IOC의 MITRE ATT&CK 매핑, 소스 정보
- **STIX 내보내기**: JSON 번들 다운로드

### 5.4 STIX 2.1 내보내기

```bash
# CLI로 STIX 내보내기
python cli.py stix-export --output 3cx_stix_bundle.json
```

출력 파일에는 다음 STIX 객체가 포함됩니다:
- `indicator` — IOC별 STIX Indicator
- `threat-actor` — Lazarus Group (UNC4736)
- `relationship` — Indicator → indicates → ThreatActor

### 5.5 REST API

```bash
# 전체 IOC 조회
curl http://localhost:5000/api/iocs

# 검색
curl "http://localhost:5000/api/iocs?q=3CX"

# STIX 번들
curl http://localhost:5000/api/stix
```

### 5.6 테스트 실행

```bash
python -m pytest tests/ -v
```

> 45개 테스트가 모두 통과해야 합니다.

---

## 6. Step 4: SOC 대시보드 모니터링 (SOC Dashboard)

> **목적**: 3CX 공급망 공격 대응 현황을 실시간 시각화합니다.

### 6.1 실행

```bash
cd ../soc-dashboard
python3 -m http.server 8080
```

브라우저에서 `http://localhost:8080` 접속

### 6.2 대시보드 구성 요소

**상단 배너**:
- 3CX Supply Chain Attack 시나리오 정보
- 인시던트 ID: INC-2023-0329
- 상태: Active / Investigating

**위협 카운트 카드**:
- Critical / High / Medium / Low 등급별 이벤트 수
- 총 이벤트 수

**24시간 이벤트 타임라인**:
- 시간대별 이벤트 발생 추이 (Canvas 차트)
- 공격 단계별 시각적 구분

**Kill Chain 시각화**:
- 7단계 Kill Chain 진행 상태
- Reconnaissance → Weaponization → Delivery → Exploitation → Installation → C2 → Actions on Objectives

**MITRE ATT&CK 매핑 테이블**:
- 10개 기법 커버리지 현황
- 기법별 탐지 도구 매핑

**C2 네트워크 토폴로지**:
- Canvas 기반 네트워크 그래프
- 감염 호스트 → C2 서버 연결 시각화

**보안 장비 상태**:
- Firewall, SIEM, EDR, NAC, WAF 상태 모니터링
- 5초 간격 자동 갱신

### 6.3 데이터 커스터마이징

대시보드 데이터는 `data/sample-data.json`에서 로드됩니다. 이 파일을 수정하면 대시보드에 표시되는 내용을 변경할 수 있습니다.

```bash
# 데이터 파일 확인
cat data/sample-data.json | python3 -m json.tool | head -30
```

---

## 7. Step 5: 인시던트 대응 (Incident Response Tool)

> **목적**: 3CX 인시던트 티켓을 관리하고 공급망 공격 대응 플레이북을 실행합니다.

### 7.1 초기화

```bash
cd ../incident-response-tool
pip install -r requirements.txt
```

**3CX 인시던트 시드 데이터 로드**:

```bash
python sample_data/seed.py
```

이 명령은 `INC-2023-0329` 인시던트와 16개 타임라인 이벤트를 생성합니다.

### 7.2 인시던트 조회

```bash
# 인시던트 목록
python -m ir_tool.cli list
```

```
ID  | Title                              | Severity | Status        | Assignee
1   | 3CX Supply Chain Attack Detection  | critical | investigating | DFIR Team
```

```bash
# 인시던트 상세 조회
python -m ir_tool.cli show 1
```

출력에는 인시던트 메타데이터, 감염 범위, MITRE 기법 매핑 등이 포함됩니다.

### 7.3 타임라인 조회

```bash
python -m ir_tool.cli timeline 1
```

```
=== Incident Timeline: INC-2023-0329 ===

2023-03-29 10:30:00  [DETECTION]   EDR alert: Suspicious DLL side-loading detected
2023-03-29 10:35:00  [DETECTION]   SOC L1: Alert confirmed, incident created
2023-03-29 10:40:00  [ANALYSIS]    SOC L2: DLL side-loading pattern analysis
2023-03-29 10:50:00  [ANALYSIS]    TI team: IOC match confirmed (3CX campaign)
2023-03-29 11:00:00  [ANALYSIS]    CISO briefed, 12 infected hosts identified
2023-03-29 11:15:00  [CONTAINMENT] 12 hosts isolated via NAC policy
2023-03-29 11:30:00  [CONTAINMENT] 21 C2 domains blocked (firewall + DNS)
...
2023-03-29 15:30:00  [POST]        KISA incident report submitted
```

### 7.4 플레이북 조회 및 실행

**사용 가능한 플레이북 확인**:

```bash
python -m ir_tool.cli playbook-list
```

```
Available Playbooks:
  - supply_chain_attack  (공급망 공격 대응) [critical]
  - brute_force          (브루트포스 공격 대응)
  - malware              (말웨어 감염 대응)
  - phishing             (피싱 공격 대응)
  - ddos                 (DDoS 공격 대응)
```

**공급망 공격 플레이북 상세**:

```bash
python -m ir_tool.cli playbook-show supply_chain_attack
```

19단계 대응 절차가 6개 Phase로 구분되어 출력됩니다:
- Phase 1: Detection (탐지) — EDR 알림 확인, IOC TI 조회
- Phase 2: Analysis (분석) — DLL 분석, 감염 범위, C2 분석
- Phase 3: Containment (격리) — 네트워크 격리, C2 차단, 소프트웨어 제거
- Phase 4: Eradication (제거) — 포렌식, 자격증명 확인, 패스워드 리셋
- Phase 5: Recovery (복구) — 클린 이미지, 대체 솔루션, 모니터링
- Phase 6: Post-Incident (사후) — 리포트, KISA 신고

**플레이북 실행 (인시던트에 적용)**:

```bash
python -m ir_tool.cli playbook-run 1 supply_chain_attack
```

### 7.5 인시던트 리포트 생성

```bash
python -m ir_tool.cli report 1
```

Markdown 형식의 인시던트 대응 보고서가 생성됩니다. 보고서에는 다음이 포함됩니다:
- 인시던트 요약 (ID, 심각도, 상태, 담당자)
- 감염 범위 및 영향도
- 대응 타임라인
- 사용된 MITRE ATT&CK 기법
- 조치 사항 및 권고

### 7.6 추가 CLI 커맨드

```bash
# 새 인시던트 생성
python -m ir_tool.cli create --title "New Incident" --severity high

# 인시던트 상태 변경
python -m ir_tool.cli status 1 contained

# 인시던트 담당자 배정
python -m ir_tool.cli assign 1 "Security Team"
```

---

## 8. 통합 시나리오 데이터 설명

### 8.1 shared/scenario.json

시나리오 메타데이터를 정의합니다.

| 필드 | 내용 |
|------|------|
| `scenario.id` | SCN-2023-3CX |
| `scenario.based_on.campaign_id` | C0057 (MITRE ATT&CK) |
| `threat_actor.name` | Lazarus Group |
| `environment.victim_org.name` | SecureTech Corp |
| `attack_chain` | 10개 MITRE 기법 매핑 |

### 8.2 shared/iocs.json

실제 3CX 공격의 IOC 28건을 JSON으로 구조화했습니다.

- `file_indicators` — 악성 파일 해시 4건 (SHA256, MD5)
- `network_indicators.c2_domains` — C2 도메인 21건 (위장 대상 포함)
- `network_indicators.github_urls` — GitHub ICO URL 3건

### 8.3 shared/timeline.json

8단계 공격 타임라인을 시간순으로 기록합니다.

| 단계 | 시각 | MITRE |
|------|------|-------|
| 1. Infection | 03-22 14:00 | T1195.002, T1574.002, T1497.003 |
| 2. Activation | 03-29 09:00 | T1140, T1071.001 |
| 3. C2 Communication | 03-29 09:05 | T1071.001, T1573.002 |
| 4. Data Collection | 03-29 09:10 | T1005, T1082, T1033 |
| 5. Data Exfiltration | 03-29 09:30 | T1041 |
| 6. Detection | 03-29 10:30 | — |
| 7. Response | 03-29 11:00 | — |
| 8. Recovery | 03-29 14:00 | — |

### 8.4 shared/logs/

| 파일 | 형식 | 건수 | 내용 |
|------|------|------|------|
| `sysmon.log` | Sysmon XML 이벤트 | 118건 | 프로세스 생성, DLL 로드, 네트워크 연결 |
| `proxy.log` | Squid 프록시 로그 | 94건 | HTTP/HTTPS 접속 기록 (C2 도메인 포함) |
| `firewall.log` | Palo Alto 방화벽 | 64건 | 트래픽 허용/차단 로그 |
| `edr_alerts.json` | CrowdStrike Falcon | 7건 | EDR 알림 (DLL 사이드로딩, C2 통신) |

---

## 9. 트러블슈팅

### Q: `ModuleNotFoundError: No module named 'flask'`

```bash
pip install flask
```

### Q: `ModuleNotFoundError: No module named 'yaml'`

```bash
pip install pyyaml
```

### Q: Log Analyzer가 로그를 파싱하지 못합니다

Log Analyzer는 각 로그 형식에 맞는 파서를 자동 선택합니다. 지원 형식:
- Sysmon (XML 형식)
- Squid Proxy (timestamp CONNECT/GET 형식)
- auth.log (PAM 인증 로그)
- iptables (커널 방화벽 로그)
- syslog (RFC 3164)
- Apache/Nginx access log

파일 형식이 맞지 않으면 `Unknown format` 경고가 출력됩니다.

### Q: Mini-SIEM 룰이 매칭되지 않습니다

룰 디렉토리 경로를 확인하세요:

```bash
python -m siem run <로그파일> --rules rules/
```

`--rules` 경로가 `rules/` 디렉토리를 가리키는지 확인합니다.

### Q: Threat Intel Platform DB가 비어 있습니다

초기화 명령을 실행하세요:

```bash
python cli.py init --sample
```

`--sample` 옵션이 있어야 3CX IOC가 로드됩니다.

### Q: SOC Dashboard가 빈 페이지입니다

`data/sample-data.json` 파일이 있는지 확인하세요:

```bash
ls -la data/sample-data.json
```

### Q: Incident Response Tool에서 인시던트가 없습니다

시드 데이터를 먼저 실행하세요:

```bash
python sample_data/seed.py
```

### Q: 포트가 이미 사용 중입니다

다른 포트로 변경:

```bash
# SOC Dashboard
python3 -m http.server 8081

# Threat Intel Platform
python app.py --port 5001  # 또는 app.py를 편집하여 포트 변경
```

---

## 전체 파이프라인 한 번에 실행 (Quick Run)

아래 명령을 순서대로 실행하면 전체 시뮬레이션을 체험할 수 있습니다:

```bash
# 프로젝트 루트로 이동
cd incident-response-portfolio

# 의존성 설치
pip install flask pyyaml

# Step 1: 로그 분석
cd log-analyzer
python -m log_analyzer ../shared/logs/sysmon.log ../shared/logs/proxy.log ../shared/logs/firewall.log
cd ..

# Step 2: SIEM 상관분석
cd mini-siem
python -m siem run ../shared/logs/sysmon.log ../shared/logs/proxy.log ../shared/logs/firewall.log \
  --rules rules/ --alert-log 3cx_alerts.jsonl
cd ..

# Step 3: 위협 인텔리전스
cd threat-intel-platform
python cli.py init --sample
python cli.py search "3CX"
cd ..

# Step 4: SOC 대시보드 (백그라운드)
cd soc-dashboard
python3 -m http.server 8080 &
cd ..

# Step 5: 인시던트 대응
cd incident-response-tool
python sample_data/seed.py
python -m ir_tool.cli list
python -m ir_tool.cli show 1
python -m ir_tool.cli timeline 1
python -m ir_tool.cli playbook-show supply_chain_attack
python -m ir_tool.cli report 1
cd ..
```

> 완료 후 브라우저에서 `http://localhost:8080`을 열어 SOC 대시보드를 확인하세요.
> Threat Intel Platform 웹 UI는 별도 터미널에서 `cd threat-intel-platform && python app.py`로 실행 후 `http://localhost:5000`에서 확인합니다.
