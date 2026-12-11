# Security Log Analyzer

Python 기반 보안 로그 분석 도구. 다양한 로그 형식을 파싱하고 이상 징후를 탐지하여 보안 관제에 활용합니다.

## 기능

### 로그 파서
| 로그 형식 | 설명 |
|-----------|------|
| Syslog | 시스템 로그 (systemd, cron, kernel 등) |
| Apache/Nginx | 웹 서버 액세스 로그 (Combined Log Format) |
| iptables | 방화벽 로그 (UFW/iptables DROP/REJECT/ACCEPT) |
| auth.log | SSH 인증 로그 (성공/실패/잘못된 사용자) |
| Sysmon | Windows Sysmon 이벤트 로그 (프로세스 생성, 네트워크 연결, DLL 로드, DNS 쿼리 등) |
| Proxy (Squid) | 프록시 액세스 로그 (HTTP/HTTPS 요청, 차단, 캐시 상태) |

### 이상 탐지
- **Brute Force** — 동일 IP에서 반복된 로그인 실패 (임계값 조정 가능)
- **Port Scan** — 동일 IP에서 다수 포트 접근 시도
- **DDoS 의심** — 짧은 시간 내 대량 HTTP 요청
- **비인가 접근** — `/wp-admin`, `/.env`, `/etc/passwd` 등 민감 경로 요청

### 통계 분석
- IP별 접속 횟수 (상위 20개)
- 시간대별 이벤트 분포
- 로그 유형별/심각도별 분류
- HTTP 상태코드 분포 및 에러율

### 리포트
- JSON 형식 — 후처리/연동 용도
- 텍스트 형식 — 가독성 높은 콘솔 리포트

## 설치

별도 설치 없이 Python 3.8 이상이면 실행 가능합니다 (표준 라이브러리만 사용).

```bash
cd incident-response-portfolio/log-analyzer
```

## 사용법

### 기본 실행

```bash
# 샘플 로그 전체 분석 (텍스트 리포트)
python -m log_analyzer samples/auth.log samples/access.log samples/iptables.log samples/syslog.log

# JSON 리포트로 출력
python -m log_analyzer samples/auth.log samples/access.log -f json

# 파일로 저장
python -m log_analyzer samples/*.log -f json -o report.json
```

### 로그 타입 지정

자동 감지가 기본이지만, 명시적으로 지정할 수도 있습니다:

```bash
python -m log_analyzer -t auth /var/log/auth.log
python -m log_analyzer -t apache /var/log/apache2/access.log
```

### 탐지 임계값 조정

```bash
# 로그인 실패 10회 이상을 brute force로 판정
python -m log_analyzer samples/auth.log --brute-force-threshold 10

# 포트 스캔: 20개 이상 포트 접근 시 알림
python -m log_analyzer samples/iptables.log --port-scan-threshold 20

# DDoS: 30초 내 50건 이상 요청 시 알림
python -m log_analyzer samples/access.log --ddos-threshold 50 --ddos-window 30
```

## 3CX 공급망 공격 시나리오

`shared/` 디렉토리의 통합 시나리오 로그를 분석할 수 있습니다. 이 시나리오는 2023년 실제 3CX Supply Chain Attack (MITRE C0057)을 기반으로 합니다.

```bash
# Sysmon 로그 분석 (DLL 사이드로딩, C2 연결, 프로세스 행위)
python -m log_analyzer ../shared/logs/sysmon.log -t sysmon

# 프록시 로그 분석 (C2 HTTPS 통신, GitHub ICO 다운로드)
python -m log_analyzer ../shared/logs/proxy.log -t proxy

# 방화벽 로그 분석
python -m log_analyzer ../shared/logs/firewall.log -t iptables

# 전체 로그 통합 분석
python -m log_analyzer ../shared/logs/sysmon.log ../shared/logs/proxy.log ../shared/logs/firewall.log

# JSON 리포트로 출력
python -m log_analyzer ../shared/logs/sysmon.log ../shared/logs/proxy.log -f json -o 3cx_report.json
```

### 주요 탐지 포인트
- **DLL 사이드로딩**: 3CXDesktopApp.exe가 트로이화된 ffmpeg.dll 로드 (Sysmon EventID 7)
- **C2 통신**: akamaicontainer.com, azuredeploystore.com 등 알려진 C2 도메인 접속 (Sysmon EventID 3, 22)
- **GitHub ICO 다운로드**: raw.githubusercontent.com/IconStorages 경로 접근 (프록시 로그)
- **데이터 유출**: C2 채널을 통한 HTTPS 암호화 전송 (프록시 로그)

## 테스트

```bash
python -m pytest tests/ -v
```

## 프로젝트 구조

```
log-analyzer/
├── log_analyzer/
│   ├── __init__.py      # 패키지 초기화
│   ├── __main__.py      # python -m 실행 진입점
│   ├── cli.py           # CLI 인터페이스 (argparse)
│   ├── models.py        # LogEntry 데이터 모델
│   ├── parsers.py       # 로그 파서 (Syslog, Apache, Nginx, iptables, auth)
│   ├── detector.py      # 이상 탐지 엔진
│   ├── stats.py         # 통계 분석
│   └── reporter.py      # JSON/텍스트 리포트 생성
├── samples/
│   ├── access.log       # Apache 액세스 로그 샘플
│   ├── auth.log         # SSH 인증 로그 샘플
│   ├── iptables.log     # 방화벽 로그 샘플
│   └── syslog.log       # 시스템 로그 샘플
├── tests/
│   ├── test_parsers.py  # 파서 단위 테스트
│   ├── test_detector.py # 이상 탐지 테스트
│   ├── test_stats.py    # 통계 분석 테스트
│   ├── test_reporter.py # 리포트 생성 테스트
│   └── test_cli.py      # CLI 및 통합 테스트
└── README.md
```

## 샘플 출력

```
============================================================
       SECURITY LOG ANALYSIS REPORT
============================================================
Generated: 2024-12-10T15:00:00

--- ALERT SUMMARY ---
  Total Alerts:  4
  Critical:      0
  High:          2
  Medium:        1
  Low:           0

--- STATISTICS ---
  Total Log Entries: 62

  Entries by Type:
    apache            20
    auth              17
    iptables          14
    syslog            11
...
```
