# Threat Intelligence Platform (TIP)

IOC(Indicators of Compromise, 침해지표)를 수집, 관리, 조회할 수 있는 위협 인텔리전스 플랫폼입니다.

## 주요 기능

- **IOC 데이터베이스**: IP, 도메인, 해시(MD5/SHA256), URL, 이메일 등 IOC 저장/관리 (SQLite)
- **IOC 조회/검색**: 키워드 검색, 유형별/위협등급별/소스별 필터링, 페이지네이션
- **IOC 등록**: 소스, 위협 유형, 신뢰도, 설명, 태그 포함
- **STIX 2.1 내보내기**: IOC를 STIX 2.1 JSON 번들로 내보내기
- **대시보드**: IOC 유형별 분포, 심각도 현황, 소스별 통계, 최근 등록 현황
- **CLI + 웹 인터페이스**: Flask 기반 웹 UI 및 커맨드라인 도구
- **REST API**: 프로그래밍 방식 접근을 위한 JSON API

## 설치 및 실행

```bash
# 의존성 설치
pip install -r requirements.txt

# 데이터베이스 초기화 + 샘플 데이터 로드
python cli.py init --sample

# 웹 서버 실행
python app.py
# http://localhost:5000 접속
```

## CLI 사용법

```bash
# 데이터베이스 초기화
python cli.py init
python cli.py init --sample    # 샘플 데이터 포함

# IOC 추가
python cli.py add ip 192.168.1.1 --severity high --threat-type malware --source internal --confidence 85 --description "Suspicious IP" --tags "malware,c2"

# IOC 검색
python cli.py search                        # 전체 목록
python cli.py search "emotet"               # 키워드 검색
python cli.py search --type ip              # 유형별 필터
python cli.py search --severity critical    # 심각도별 필터

# IOC 상세 정보
python cli.py info 1

# IOC 비활성화
python cli.py delete 1

# STIX 2.1 내보내기
python cli.py export                                # 전체 내보내기 (stdout)
python cli.py export --type ip --severity critical  # 필터 적용
python cli.py export -o stix_bundle.json            # 파일 저장

# 통계
python cli.py stats
```

## REST API

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/iocs` | IOC 검색 (q, type, severity, source, limit, offset) |
| POST | `/api/iocs` | IOC 추가 (JSON body) |
| GET | `/api/iocs/<id>` | IOC 상세 조회 |
| DELETE | `/api/iocs/<id>` | IOC 비활성화 |
| GET | `/api/stats` | 통계 조회 |
| GET | `/api/export/stix` | STIX 2.1 JSON 내보내기 |

### API 사용 예시

```bash
# IOC 추가
curl -X POST http://localhost:5000/api/iocs \
  -H "Content-Type: application/json" \
  -d '{"type":"ip","value":"10.0.0.1","severity":"high","threat_type":"c2","confidence":85}'

# IOC 검색
curl "http://localhost:5000/api/iocs?type=ip&severity=critical"

# STIX 내보내기
curl "http://localhost:5000/api/export/stix?severity=critical"
```

## 디렉토리 구조

```
threat-intel-platform/
├── app.py              # Flask 웹 애플리케이션
├── cli.py              # CLI 도구
├── models.py           # 데이터베이스 모델/CRUD
├── stix_export.py      # STIX 2.1 내보내기
├── sample_data.py      # 샘플 IOC 데이터
├── requirements.txt    # Python 의존성
├── data/               # SQLite 데이터베이스
├── static/css/         # 웹 UI 스타일
├── templates/          # Flask 템플릿
└── tests/              # 단위 테스트
    ├── test_models.py
    ├── test_stix.py
    └── test_app.py
```

## 테스트

```bash
python -m pytest tests/ -v
```

## 기술 스택

- **Backend**: Python 3, Flask
- **Database**: SQLite3
- **Export**: STIX 2.1 JSON
- **Frontend**: HTML, CSS (다크 테마)

## IOC 유형

| Type | Description | Example |
|------|-------------|---------|
| ip | IP 주소 | 192.168.1.1 |
| domain | 도메인 | evil.example.com |
| md5 | MD5 해시 | d41d8cd98f00b204... |
| sha256 | SHA256 해시 | e3b0c44298fc1c14... |
| url | URL | https://evil.com/mal |
| email | 이메일 | bad@example.com |

## 심각도 등급

| Level | Description |
|-------|-------------|
| critical | 즉각 대응 필요, APT/랜섬웨어 관련 |
| high | 높은 위험도, 알려진 악성 인프라 |
| medium | 중간 위험도, 추가 분석 필요 |
| low | 낮은 위험도, 정보성 |
