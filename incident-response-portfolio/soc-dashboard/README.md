# SOC Dashboard

보안관제센터(Security Operations Center) 실시간 위협 모니터링 대시보드입니다.

## 주요 기능

- **위협 등급별 현황** - Critical / High / Medium / Low 이벤트 실시간 카운트
- **이벤트 타임라인** - 24시간 시간대별 이벤트 발생 추이 (Chart.js)
- **상위 위협 목록** - 최근 탐지된 보안 인시던트 테이블 (ID, 심각도, 유형, IP, 상태, 담당자)
- **네트워크 트래픽** - 위협 소스 IP, 프로토콜 분포, 대역폭 현황
- **시스템 상태 모니터** - 방화벽, IDS/IPS, SIEM 등 보안 장비 CPU/메모리/알림 현황
- **실시간 시뮬레이션** - 5초 간격 카운트 및 시스템 메트릭 자동 갱신

## 기술 스택

| 항목 | 사용 기술 |
|------|-----------|
| Frontend | HTML5, CSS3, JavaScript (ES5+) |
| 차트 | Chart.js 4.4.1 (CDN) |
| 데이터 | JSON 기반 샘플 데이터 |
| 테마 | 다크 테마, 반응형 |

## 실행 방법

```bash
# 프로젝트 디렉토리로 이동
cd incident-response-portfolio/soc-dashboard

# 로컬 서버 실행 (Python)
python3 -m http.server 8080

# 브라우저에서 접속
# http://localhost:8080
```

> `fetch()`를 사용하므로 로컬 파일 시스템(`file://`)에서는 동작하지 않습니다. 반드시 HTTP 서버를 통해 접속하세요.

## 디렉토리 구조

```
soc-dashboard/
├── README.md
├── index.html          # 메인 대시보드 (싱글 페이지)
└── data/
    └── sample-data.json  # 샘플 보안 이벤트 데이터
```

## 샘플 데이터

`data/sample-data.json`에 포함된 데모 데이터:

- 24시간 이벤트 15,847건 (Critical 23 / High 187 / Medium 1,456 / Low 14,181)
- 보안 인시던트 10건 (Brute Force, C2 통신, 데이터 유출, 권한 상승, SQL Injection 등)
- 위협 소스 IP 5개 (CN, RU, KP, IR 등)
- 모니터링 대상 시스템 10대 (Firewall, IDS/IPS, SIEM, WAF 등)

## 대시보드 구성

| 섹션 | 설명 |
|------|------|
| Severity Cards | Critical~Low 등급별 이벤트 수 |
| Stats Row | 총 이벤트, 활성 인시던트, 해결 건수, 평균 대응시간 |
| Event Timeline | 24시간 등급별 이벤트 추이 (Stacked Area) |
| Protocol Distribution | 네트워크 프로토콜 비율 (Doughnut) + 대역폭 |
| Recent Threats | 최근 위협 인시던트 상세 테이블 |
| Top Threat Sources | 외부 위협 IP 차단율 |
| System Status | 보안 장비 상태/리소스/알림 모니터 |
