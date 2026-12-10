# 네트워크 트래픽 분석 보고서

## 분석 개요

| 항목 | 내용 |
|------|------|
| 분석 도구 | Wireshark 4.2, Zeek 6.0, NetworkMiner 2.9 |
| 분석 대상 | KDF-FW01 미러링 포트 PCAP (2024-11-18 ~ 11-25) |
| PCAP 크기 | 약 2.3 GB |
| 분석자 | IR Analyst |

---

## 1. C2 통신 패턴 분석

### 1.1 Primary C2 서버

```
서버: api-service.darkcloud[.]live (45.77.128[.]93)
포트: 443/tcp (HTTPS)
위치: Vultr VPS, Tokyo JP (AS-CHOOPA)
인증서:
  - Subject: CN=api-service.darkcloud.live
  - Issuer: Let's Encrypt Authority X3
  - Serial: 03:a1:b2:c3:d4:e5:f6:a7:b8:c9
  - Valid: 2024-10-15 ~ 2025-01-13
  - JA3: 72a589da586844d7f0818ce684948eea
  - JA3S: ae4edc6faf64d08308082ad26be60767
```

### 1.2 비콘 간격 분석

Wireshark 타임스탬프 기반으로 C2 체크인 간격을 추출하여 분석했다.

```
업무시간 (09:00~18:00 KST):
  평균 간격: 28.4분
  최소 간격: 19분
  최대 간격: 42분
  표준편차: 7.2분
  → 20~40분 랜덤 지터(jitter) 적용 패턴

비업무시간 (18:00~09:00 KST):
  평균 간격: 118.7분 (약 2시간)
  → 탐지 회피를 위한 비콘 간격 증가

주말 (토, 일):
  비콘 발생 없음
  → 근무 패턴 인식 기반 C2 운영
```

### 1.3 비콘 패킷 구조

```
[TLS 1.2 Application Data]
├── HTTP POST /api/v2/status
├── Content-Type: application/json
├── User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36
├── Cookie: session=<XOR+Base64 인코딩된 시스템 정보>
└── Body: <XOR+Base64 인코딩된 명령 결과>

응답:
├── 200 OK
├── Content-Type: application/json
└── Body: <XOR+Base64 인코딩된 명령어>
```

XOR 키: `0x5A` (고정 키, 모든 비콘에서 동일하게 사용)

### 1.4 디코딩된 비콘 데이터 샘플

**체크인 (클라이언트 → C2):**
```json
{
  "id": "PARKJY-PC_KDF_a7b8c9d0",
  "type": "checkin",
  "os": "Windows 10 Pro 22H2",
  "user": "KDF\\parkjy",
  "hostname": "PARKJY-PC",
  "ip": "10.10.10.112",
  "pid": 4488,
  "arch": "x64",
  "av": "CrowdStrike Falcon",
  "uptime": 72340
}
```

**명령 수신 (C2 → 클라이언트):**
```json
{
  "task_id": "t_20241120_001",
  "command": "shell",
  "args": "net group \"Domain Admins\" /domain",
  "timeout": 30
}
```

---

## 2. 내부 이동 트래픽 분석

### 2.1 RDP 세션 (10.10.10.112 → 10.10.10.87)

```
시작 시각: 2024-11-20 14:23:08 KST
종료 시각: 2024-11-20 16:23:12 KST
지속 시간: 약 2시간
전송 데이터: 약 2 MB (정상 RDP 세션 수준)

특이사항:
- RDP 연결 전 10.10.10.112에서 10.10.10.87로의
  SMB 인증 실패 3건 발생 (admin, administrator, lee.sh)
- 탈취된 lee.sh 자격증명으로 RDP 접속 성공
```

### 2.2 PsExec (10.10.10.87 → 10.10.20.10)

```
시작 시각: 2024-11-21 10:12:28 KST
프로토콜: SMB (445/tcp)
관찰 패턴:
  1. SMB2 세션 설정 (NTLM 인증, lee.sh)
  2. ADMIN$ 공유 접근
  3. PSEXESVC.exe 업로드
  4. 서비스 생성 및 시작
  5. Named Pipe 통신 (\PSEXESVC)
```

### 2.3 SQL 데이터 접근 (10.10.20.10 → 10.10.20.50)

```
시작 시각: 2024-11-23 23:14:22 KST
포트: 1433/tcp (MS-SQL TDS 프로토콜)
인증: SQL 인증 (sa 계정)
쿼리: SELECT * FROM KDF_PROD.dbo.Transactions WHERE TransDate > '2024-01-01'
결과 크기: 약 130 MB (CSV)
```

---

## 3. 데이터 유출 트래픽 분석

### 3.1 유출 세션 상세

| 세션 | 시작 시각 | 소스 | 목적지 | 전송량 | 소요시간 |
|------|----------|------|--------|--------|---------|
| #1 | 11/24 02:00 | 10.10.20.50:54001 | 45.77.128.93:443 | 50 MB | 30분 |
| #2 | 11/24 02:32 | 10.10.20.50:54123 | 45.77.128.93:443 | 50 MB | 32분 |
| #3 | 11/24 03:05 | 10.10.20.50:54256 | 45.77.128.93:443 | 32 MB | 28분 |
| **합계** | | | | **132 MB** | **90분** |

### 3.2 유출 특성

```
- 프로토콜: HTTPS (TLS 1.2)
- HTTP Method: POST
- Endpoint: /api/v2/upload
- Content-Type: application/octet-stream
- 전송 속도: 약 1.5 MB/분 (의도적 저속 전송)
- 분할 단위: 50 MB (data.7z.001, .002, .003)
- 시간대: 새벽 02:00~04:30 (업무 외 시간)

핵심 이상점:
- 서버망(10.10.20.0/24)에서 외부로의 직접 HTTPS 연결
- 프록시 미경유 (정책 위반)
- 새벽 시간대 대량 아웃바운드
- 목적지 IP가 C2 서버와 동일
```

---

## 4. DNS 분석

### Zeek DNS 로그에서 추출한 의심 쿼리

```
Timestamp           Client          Query                           Type  Answer
2024-11-18 09:47:33 10.10.10.112    cdn-storage.darkcloud.live      A     45.77.128.93
2024-11-18 09:47:42 10.10.10.112    api-service.darkcloud.live      A     45.77.128.93
2024-11-22 15:30:10 10.10.10.112    cdn-assets.cloudfront-cdn.xyz   A     103.45.67.221

WHOIS 조회 결과:
- darkcloud.live: 등록일 2024-10-10, Registrar: Namecheap, Privacy Guard 사용
- cloudfront-cdn.xyz: 등록일 2024-10-12, Registrar: Namecheap, Privacy Guard 사용
- 두 도메인 모두 최근 등록, Whois 보호 적용 → 공격 인프라 의심
```

---

## 5. 네트워크 IOC 요약

| 유형 | 값 | 비고 |
|------|-----|------|
| IP | 45.77.128[.]93 | Primary C2 |
| IP | 103.45.67[.]221 | Fallback C2 |
| Domain | api-service.darkcloud[.]live | Primary C2 도메인 |
| Domain | cdn-storage.darkcloud[.]live | 페이로드 다운로드 |
| Domain | cdn-assets.cloudfront-cdn[.]xyz | Fallback C2 도메인 |
| JA3 | 72a589da586844d7f0818ce684948eea | 악성코드 TLS 핑거프린트 |
| JA3S | ae4edc6faf64d08308082ad26be60767 | C2 서버 TLS 핑거프린트 |
| URL | /api/v2/status | C2 체크인 엔드포인트 |
| URL | /api/v2/upload | 데이터 유출 엔드포인트 |
| URL | /assets/update.dat | 페이로드 다운로드 경로 |
