# 인시던트 대응 도구 (Incident Response Tool)

보안 인시던트를 체계적으로 관리하고 대응 플레이북을 실행하는 CLI 도구입니다.

## 주요 기능

- **인시던트 티켓 관리** - 생성, 조회, 상태 변경, 담당자 배정
- **대응 플레이북** - YAML 기반 시나리오별 플레이북 (브루트포스, 말웨어, 피싱, DDoS, 공급망 공격)
- **플레이북 실행 엔진** - 단계별 실행 및 진행 추적
- **타임라인 기록** - 대응 과정의 모든 활동을 시간순 기록
- **리포트 생성** - Markdown 형식의 인시던트 대응 리포트 자동 생성

## 3CX 공급망 공격 사례 기반

본 도구는 **3CX 공급망 공격(2023, MITRE ATT&CK C0057)** 시나리오를 중심으로 구성되어 있습니다.

- **플레이북**: `playbooks/supply_chain_attack.yaml` - 6단계(탐지→분석→격리→제거→복구→사후대응) 19개 단계
- **샘플 데이터**: `sample_data/seed.py` - SecureTech Corp의 3CX 감염 대응 타임라인 (2023-03-29)
- **대응 타임라인**: EDR 탐지(10:30) → KISA 신고(15:30) 까지 End-to-End 시뮬레이션

### 참고 보고서

- Mandiant: "3CX Software Supply Chain Compromise" - 연쇄 공급망 공격 최초 사례 분석
- CrowdStrike: LABYRINTH CHOLLIMA / Lazarus Group 위협 분석
- SentinelOne: "SmoothOperator" - DLL 사이드로딩 메커니즘 상세 분석
- CISA: Alert AA23-089A - 공급망 공격 권고

## 설치

```bash
pip install -r requirements.txt
```

## 빠른 시작

```bash
# 샘플 데이터 생성
python sample_data/seed.py

# 인시던트 목록 조회
python -m ir_tool.cli list

# 인시던트 상세 조회 (3CX 공급망 공격)
python -m ir_tool.cli show 1

# 타임라인 조회
python -m ir_tool.cli timeline 1
```

## 사용법

### 인시던트 관리

```bash
# 인시던트 생성
python -m ir_tool.cli create "SSH 브루트포스 탐지" \
  -s high -c brute_force \
  -d "외부 IP에서 SSH 대량 로그인 시도" \
  -a "김보안" --source-ip "203.0.113.50"

# 인시던트 목록 (필터링)
python -m ir_tool.cli list --status open --severity critical

# 상태 변경
python -m ir_tool.cli status 1 investigating

# 담당자 배정
python -m ir_tool.cli assign 1 "이분석"
```

### 타임라인

```bash
# 타임라인 조회
python -m ir_tool.cli timeline 1

# 타임라인 이벤트 추가
python -m ir_tool.cli timeline 1 --add "SIEM 로그 분석 완료" --type analysis --actor "김보안"
```

### 플레이북

```bash
# 플레이북 목록
python -m ir_tool.cli playbook-list

# 플레이북 상세
python -m ir_tool.cli playbook-show supply_chain_attack

# 플레이북 실행
python -m ir_tool.cli playbook-run 1 supply_chain_attack

# 단계 실행 (0부터 시작)
python -m ir_tool.cli playbook-step 1 0 --output "EDR 알림 확인 완료"

# 단계 건너뛰기
python -m ir_tool.cli playbook-step 1 1 --skip --output "해당 없음"

# 실행 상태 확인
python -m ir_tool.cli playbook-status 1
```

### 리포트

```bash
# 리포트 출력
python -m ir_tool.cli report 1

# 리포트 파일 저장
python -m ir_tool.cli report 1 -o report_inc001.md
```

## 플레이북 구조

플레이북은 `playbooks/` 디렉토리에 YAML 파일로 정의됩니다.

```yaml
id: supply_chain_attack
name: 공급망 공격 대응
category: supply_chain_attack
severity: critical
description: 소프트웨어 공급망을 통한 악성코드 배포 공격 대응 플레이북

steps:
  - name: EDR 알림 확인 및 초기 분류
    phase: detection
    description: EDR 알림 확인 및 초기 분류 수행
    mode: manual
    role: SOC L1
```

### 포함된 플레이북

| ID | 이름 | 카테고리 | 심각도 | 비고 |
|----|------|----------|--------|------|
| supply_chain_attack | 공급망 공격 대응 | supply_chain_attack | critical | 3CX 사례 기반 |
| brute_force | 브루트포스 공격 대응 | brute_force | high | |
| malware | 말웨어 감염 대응 | malware | critical | |
| phishing | 피싱 메일 대응 | phishing | medium | |
| ddos | DDoS 공격 대응 | ddos | critical | |

## 인시던트 상태 흐름

```
open → investigating → containment → eradication → recovery → closed
```

## 테스트

```bash
python -m pytest tests/ -v
```

## 프로젝트 구조

```
incident-response-tool/
├── ir_tool/
│   ├── __init__.py
│   ├── cli.py              # CLI 인터페이스
│   ├── db.py               # SQLite 데이터베이스
│   ├── models.py           # 인시던트 관리 모델
│   ├── playbook.py         # 플레이북 엔진
│   ├── timeline.py         # 타임라인 관리
│   └── report.py           # 리포트 생성기
├── playbooks/
│   ├── supply_chain_attack.yaml  # 공급망 공격 대응 (3CX 기반)
│   ├── brute_force.yaml
│   ├── malware.yaml
│   ├── phishing.yaml
│   └── ddos.yaml
├── tests/
│   ├── test_db.py
│   ├── test_models.py
│   ├── test_playbook.py
│   ├── test_timeline.py
│   └── test_report.py
├── sample_data/
│   └── seed.py
├── requirements.txt
└── README.md
```

## 기술 스택

- Python 3
- SQLite3
- PyYAML
