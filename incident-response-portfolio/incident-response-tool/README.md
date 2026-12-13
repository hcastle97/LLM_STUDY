# 인시던트 대응 도구 (Incident Response Tool)

보안 인시던트를 체계적으로 관리하고 대응 플레이북을 실행하는 CLI 도구입니다.

## 주요 기능

- **인시던트 티켓 관리** - 생성, 조회, 상태 변경, 담당자 배정
- **대응 플레이북** - YAML 기반 시나리오별 플레이북 (APT 침해사고, 브루트포스, 말웨어, 피싱, DDoS)
- **플레이북 실행 엔진** - 단계별 실행 및 진행 추적
- **타임라인 기록** - 대응 과정의 모든 활동을 시간순 기록
- **리포트 생성** - Markdown 형식의 인시던트 대응 리포트 자동 생성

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

# 인시던트 상세 조회
python -m ir_tool.cli show 1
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
python -m ir_tool.cli playbook-show brute_force

# 플레이북 실행
python -m ir_tool.cli playbook-run 1 brute_force

# 단계 실행 (0부터 시작)
python -m ir_tool.cli playbook-step 1 0 --output "공격 IP: 203.0.113.50"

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
id: brute_force
name: 브루트포스 공격 대응
category: brute_force
severity: high
description: SSH/RDP 브루트포스 공격 대응 플레이북

steps:
  - name: 공격 IP 식별
    description: 로그 분석으로 공격 IP 식별
    mode: manual        # manual 또는 auto
    commands:
      - "grep 'Failed password' /var/log/auth.log"
```

### 포함된 플레이북

| ID | 이름 | 카테고리 | 심각도 |
|----|------|----------|--------|
| apt_compromise | **APT 침해사고 대응 (PB-APT-001)** | apt_compromise | critical |
| brute_force | 브루트포스 공격 대응 | brute_force | high |
| malware | 말웨어 감염 대응 | malware | critical |
| phishing | 피싱 메일 대응 | phishing | medium |
| ddos | DDoS 공격 대응 | ddos | critical |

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
│   ├── apt_compromise.yaml  # APT 침해사고 대응 (PB-APT-001)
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

## 통합 시나리오: Operation Dark Pipeline

본 도구는 "Operation Dark Pipeline - A사 공급망 웹서버 침해사고" 통합 시나리오와 연동됩니다.

### 시나리오 실행

```bash
# Operation Dark Pipeline 샘플 데이터 생성
python sample_data/seed.py

# 인시던트 확인 (INC-2024-0042)
python -m ir_tool.cli show 1

# 전체 대응 타임라인 조회 (12:00~15:00 대응 과정)
python -m ir_tool.cli timeline 1

# APT 대응 플레이북 상세 확인
python -m ir_tool.cli playbook-show apt_compromise

# 플레이북 실행 상태 (16단계 전체 완료)
python -m ir_tool.cli playbook-status 1

# 최종 인시던트 대응 리포트
python -m ir_tool.cli report 1 -o report_INC-2024-0042.md
```

### 시나리오 대응 흐름

```
12:00  SOC L1 → SIEM 알림 확인, 인시던트 티켓 생성
12:05  SOC L2 → 로그 상관분석 (공격 체인 재구성)
12:10  TI팀   → IOC 조회 → DarkPipeline 그룹 매칭
12:15  인프라팀 → web-srv-01 네트워크 격리
12:20  인프라팀 → C2 IP/도메인 방화벽 차단
12:30  DFIR팀 → 메모리 덤프/디스크 포렌식 수집
12:45  DFIR팀 → 웹셸(shell.php) 제거
12:50  DFIR팀 → crontab 백도어/ld.so.preload 루트킷 제거
13:00  보안팀  → 전체 패스워드 리셋, SSH 키 교체
13:15  보안팀  → deploy 계정 비활성화, sudo 권한 재검토
13:30  인프라팀 → 클린 백업에서 웹서버 복원
14:00  인프라팀 → 서비스 재개, 모니터링 강화
14:30  DFIR팀 → 유출 범위 확인 (약 145K 고객 레코드)
15:00  DFIR팀 → 인시던트 리포트 작성 완료
```

## 기술 스택

- Python 3
- SQLite3
- PyYAML
