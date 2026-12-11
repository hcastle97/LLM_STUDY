# Mini-SIEM

보안 이벤트 수집, 정규화, 상관분석, 알림 기능을 갖춘 미니 SIEM(Security Information and Event Management) 시스템입니다.

## 아키텍처

```
Log Sources          Collector        Store          Correlator       Alerter
─────────────       ───────────      ─────────      ────────────     ─────────
 syslog files  ──→  Parser/      ──→  SQLite   ──→  Rule-based  ──→  Console
 CSV files         Normalizer        Events DB      Engine          File Log
                                     Alerts DB                      DB Store
                        ↑
                   YAML Detection
                   Rules (Sigma-like)
```

## 구성 요소

| 모듈 | 설명 |
|------|------|
| `siem/collector.py` | Syslog, CSV 등 다양한 형식의 로그 파서 및 정규화 |
| `siem/models.py` | NormalizedEvent, Alert 등 통일된 데이터 모델 |
| `siem/store.py` | SQLite 기반 이벤트/알림 저장소 |
| `siem/rules.py` | YAML 기반 탐지 룰 로더 (Sigma 형식 참고) |
| `siem/correlator.py` | 룰 기반 상관분석 엔진 |
| `siem/alerter.py` | 알림 생성, 로깅, DB 저장 |
| `siem/cli.py` | 커맨드라인 인터페이스 |

## 설치 및 실행

```bash
# 의존성 설치
pip install pyyaml

# 전체 파이프라인 실행 (수집 → 상관분석 → 알림)
cd incident-response-portfolio/mini-siem
python -m siem run samples/auth_bruteforce.log samples/firewall.log samples/mixed_events.csv \
  --rules rules/ --alert-log alerts.jsonl

# 개별 단계 실행
python -m siem ingest samples/auth_bruteforce.log samples/firewall.log
python -m siem correlate --rules rules/
python -m siem query events --type auth_failure --limit 10
python -m siem query alerts --severity high
```

## 탐지 룰

YAML 기반 탐지 룰은 `rules/` 디렉토리에 정의됩니다. Sigma 룰 형식을 참고했습니다.

| 룰 | 설명 | 심각도 |
|----|------|--------|
| `brute_force.yml` | 동일 IP에서 5분 내 5회 이상 로그인 실패 | HIGH |
| `port_scan.yml` | 동일 IP에서 1분 내 10회 이상 방화벽 차단 | MEDIUM |
| `account_enum.yml` | 동일 IP에서 10분 내 8회 이상 계정 열거 시도 | MEDIUM |
| `lateral_movement.yml` | 동일 사용자가 5분 내 5개 이상 호스트 접근 | CRITICAL |
| `dll_sideloading.yml` | DLL 사이드로딩 공격 탐지 (3CX ffmpeg.dll) | CRITICAL |
| `supply_chain_c2.yml` | 3CX C2 도메인 접속 탐지 | CRITICAL |
| `sleep_timer_activation.yml` | 슬립 타이머 후 활성화 패턴 탐지 | HIGH |
| `data_exfiltration.yml` | C2 채널 데이터 유출 탐지 | CRITICAL |

### 룰 작성 예시

```yaml
title: "Brute Force Login Attempt"
description: "동일 IP에서 짧은 시간 내 다수의 로그인 실패"
level: high
enabled: true
tags:
  - attack.credential_access
  - attack.t1110
detection:
  event_type: auth_failure
  group_by: source_ip
  threshold: 5
  window_seconds: 300
```

## 샘플 데이터

| 파일 | 형식 | 내용 |
|------|------|------|
| `samples/auth_bruteforce.log` | syslog | SSH 브루트포스, 계정 열거 시나리오 |
| `samples/firewall.log` | syslog | 포트 스캔, 정상 트래픽 혼합 |
| `samples/mixed_events.csv` | CSV | 횡적 이동, 프로세스 시작, 파일 접근 |

## 테스트

```bash
cd incident-response-portfolio/mini-siem
python -m pytest tests/ -v
```

## 정규화된 이벤트 스키마

모든 로그는 아래 필드를 가진 `NormalizedEvent`로 변환됩니다:

| 필드 | 타입 | 설명 |
|------|------|------|
| `event_id` | UUID | 고유 이벤트 식별자 |
| `timestamp` | datetime | 이벤트 발생 시각 |
| `source_ip` | string | 출발지 IP |
| `dest_ip` | string | 목적지 IP |
| `source_port` | int | 출발지 포트 |
| `dest_port` | int | 목적지 포트 |
| `event_type` | enum | auth_success, auth_failure, firewall_allow, firewall_deny 등 |
| `username` | string | 관련 사용자 |
| `hostname` | string | 호스트명 |
| `process_name` | string | 프로세스명 |
| `message` | string | 원본 메시지 |
| `raw_log` | string | 정규화 전 원본 로그 |

## MITRE ATT&CK 매핑

- **T1110** - Brute Force (brute_force.yml)
- **T1110.001** - Password Guessing (account_enum.yml)
- **T1046** - Network Service Discovery (port_scan.yml)
- **T1021** - Remote Services (lateral_movement.yml)
- **T1574.002** - DLL Side-Loading (dll_sideloading.yml)
- **T1071.001** - Application Layer Protocol: Web Protocols (supply_chain_c2.yml)
- **T1497.003** - Time Based Evasion (sleep_timer_activation.yml)
- **T1041** - Exfiltration Over C2 Channel (data_exfiltration.yml)

## 3CX 공급망 공격 통합 시나리오

`../shared/` 디렉토리의 시뮬레이션 로그를 사용하여 3CX 공급망 공격 시나리오를 분석할 수 있습니다.

### 시나리오 개요

- **실제 사례**: 3CX Supply Chain Attack (2023, MITRE C0057)
- **위협 그룹**: Lazarus Group (북한)
- **공격 기법**: 소프트웨어 공급망 침해 → DLL 사이드로딩 → C2 통신 → 데이터 유출
- **시뮬레이션 환경**: SecureTech Corp (가상 기업)

### 시나리오 전용 탐지 룰

| 룰 | 탐지 대상 | MITRE ATT&CK | 심각도 |
|----|-----------|--------------|--------|
| `dll_sideloading.yml` | DLL 사이드로딩 (ffmpeg.dll) | T1574.002 | CRITICAL |
| `supply_chain_c2.yml` | 3CX C2 도메인 접속 | T1071.001 | CRITICAL |
| `sleep_timer_activation.yml` | 슬립 타이머 후 활성화 패턴 | T1497.003 | HIGH |
| `data_exfiltration.yml` | C2 채널 데이터 유출 | T1041 | CRITICAL |

### 사용법

```bash
# 시나리오 로그로 전체 파이프라인 실행
python -m siem run ../shared/logs/firewall.log --rules rules/ --alert-log alerts.jsonl

# 특정 룰만 적용
python -m siem correlate --rules rules/supply_chain_c2.yml

# 알림 조회
python -m siem query alerts --severity critical
```

### IOC 참조

전체 IOC 목록은 `../shared/iocs.json`을 참조하세요.
탐지 룰의 `metadata` 섹션에 관련 IOC가 포함되어 있습니다.
