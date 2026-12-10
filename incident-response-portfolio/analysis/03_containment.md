# 3단계: 차단 및 격리 (Containment)

## 1. 차단 전략

분석 결과를 기반으로 **단기 차단**과 **장기 차단** 두 단계로 나누어 시행했다.

| 구분 | 목적 | 시행 시각 |
|------|------|----------|
| 단기 차단 | 추가 피해 방지, C2 통신 즉시 차단 | 11/25 10:30~ |
| 장기 차단 | 근본적 접근 경로 차단, 보안 체계 강화 | 11/25 14:00~ |

---

## 2. 단기 차단 (Short-term Containment)

### 2.1 C2 서버 통신 차단

**시행 시각:** 2024-11-25 10:30 KST

```
[Palo Alto 방화벽 - KDF-FW01]
차단 정책 추가:

Rule Name: BLOCK_DarkVine_C2
Source Zone: Trust, Server
Destination Zone: Untrust
Destination IP:
  - 45.77.128.93
  - 103.45.67.221
Action: Deny
Log: Yes
Profile: Alert

Rule Name: BLOCK_DarkVine_Domains
Source Zone: Trust, Server
Destination Zone: Untrust
URL Category: Custom - "DarkVine_C2_Domains"
  - darkcloud.live
  - cloudfront-cdn.xyz
  - kdf-benefits.com
Action: Deny
Log: Yes
```

**DNS 차단:**
```
[내부 DNS - 10.10.1.30]
DNS Sinkhole 등록:
  api-service.darkcloud.live → 0.0.0.0
  cdn-storage.darkcloud.live → 0.0.0.0
  cdn-assets.cloudfront-cdn.xyz → 0.0.0.0
```

### 2.2 감염 호스트 네트워크 격리

**시행 시각:** 2024-11-25 10:45 KST

| 호스트 | IP | 조치 | 비고 |
|--------|-----|------|------|
| PARKJY-PC | 10.10.10.112 | VLAN 격리 (Quarantine VLAN) | 메모리 덤프 완료 후 |
| LEESH-PC | 10.10.10.87 | VLAN 격리 | 메모리 덤프 수행 후 |
| KDF-DB01 | 10.10.20.50 | 외부 통신만 차단 (내부 서비스 유지) | 서비스 영향 최소화 |

```
[네트워크 스위치 설정]
# PARKJY-PC 격리
interface GigabitEthernet0/12
  switchport access vlan 999
  description QUARANTINE-IR2024-0047

# LEESH-PC 격리
interface GigabitEthernet0/18
  switchport access vlan 999
  description QUARANTINE-IR2024-0047
```

**격리 VLAN 999 (Quarantine) 정책:**
- 인터넷 접근: 차단
- 내부망 접근: 차단
- 보안관제망(10.10.30.0/24) 접근만 허용: 원격 포렌식 수행용

### 2.3 계정 비활성화 및 자격증명 초기화

**시행 시각:** 2024-11-25 11:00 KST

```powershell
# AD에서 탈취된 계정 즉시 비활성화
Disable-ADAccount -Identity parkjy
Disable-ADAccount -Identity lee.sh

# 활성 세션 강제 종료
# DC에서 로그온 세션 조회 및 종료
query user /server:KDF-DC01
logoff <session_id> /server:KDF-DC01

# KRBTGT 계정 비밀번호 2회 초기화 (Golden Ticket 무효화)
# 주의: 2회 초기화 사이에 충분한 간격(12시간) 필요
Reset-ADAccountPassword -Identity krbtgt
```

**SQL sa 계정:**
```sql
-- sa 계정 비밀번호 즉시 변경
ALTER LOGIN sa WITH PASSWORD = '[새로운 강력한 비밀번호]';

-- 불필요한 sa 직접 접근 비활성화
ALTER LOGIN sa DISABLE;
```

### 2.4 EDR 대응

```
[CrowdStrike Falcon]
1. VineRAT 관련 IOC 등록 (Custom IOC)
   - SHA256: e7d3f1a2b4...
   - SHA256: a1b2c3d4e5...
   - 파일명: update.exe, svchost_helper.exe, m.exe

2. 전사 호스트 스캔 (Real-time + On-demand)
   - 추가 감염 호스트 존재 여부 확인
   - 결과: 추가 감염 호스트 미발견

3. Prevention 정책 강화
   - Process Injection 탐지 임계값 하향
   - LSASS 접근 보호 강화
```

---

## 3. 장기 차단 (Long-term Containment)

### 3.1 네트워크 세그멘테이션 강화

**시행 시각:** 2024-11-25 14:00~ KST

```
[방화벽 정책 강화]

1. 서버망 → 외부 직접 통신 전면 차단
   Rule: DENY_Server_Direct_Internet
   Source: 10.10.20.0/24
   Destination: Any External
   Action: Deny
   Exception: 패치 서버, 백신 업데이트 서버만 허용 (Whitelist)

2. 업무망 → 서버망 접근 제한
   Rule: RESTRICT_Workstation_to_Server
   Source: 10.10.10.0/24
   Destination: 10.10.20.0/24
   Allowed Ports: 443(웹앱), 1433(SQL, 앱서버 IP만)
   Denied: RDP(3389), SMB(445) ← 관리자 점프서버 경유 필수

3. RDP 접근 통제
   Rule: RDP_via_JumpServer_Only
   Source: 10.10.30.100 (Jump Server)만 허용
   Destination: 10.10.20.0/24
   Port: 3389
```

### 3.2 전사 비밀번호 초기화

```
대상: 전 직원 AD 계정
조치:
  1. Domain Admins 그룹 계정: 즉시 비밀번호 변경 + MFA 적용
  2. 서비스 계정: 비밀번호 변경 + 최소 권한 재검토
  3. 일반 사용자: 48시간 이내 비밀번호 변경 강제
     → AD GPO: "Maximum password age = 0 (즉시 만료)"
  4. 모든 계정 MFA 활성화 (기존 미적용 계정 포함)
```

### 3.3 모니터링 강화

```
[SIEM 신규 알림 규칙]

1. C2 통신 패턴 탐지
   - 동일 외부 IP로의 주기적(10~60분) HTTPS 연결 패턴 탐지
   - 임계값: 동일 목적지로 5회 이상 / 4시간

2. 프록시 우회 탐지
   - 업무 PC에서 프록시를 경유하지 않는 외부 HTTPS 연결 탐지

3. 비인가 도구 실행 탐지
   - Mimikatz, PsExec, 7za.exe 등 LOLBin 실행 감지
   - LSASS 프로세스 접근 (GrantedAccess: 0x1010 등)

4. 비정상 로그온 탐지
   - 업무시간 외 Domain Admin 로그온
   - 비정상 소스에서의 RDP 연결
```

---

## 4. 차단 조치 검증

### 4.1 C2 차단 확인

```
[검증 시각] 2024-11-25 11:30 KST

테스트 1: DNS 해석
  nslookup api-service.darkcloud.live
  → 0.0.0.0 (Sinkhole 정상 동작)

테스트 2: 방화벽 차단
  SIEM에서 10.10.10.112 → 45.77.128.93 연결 시도 모니터링
  → 10:30 이후 모든 연결 "deny" 로그 확인
  → 비콘 차단 성공

테스트 3: 추가 감염 호스트
  EDR 전사 스캔 결과: 추가 감염 없음
  SIEM에서 45.77.128.93, 103.45.67.221 통신 호스트 추가 조회: 없음
```

### 4.2 차단 조치 요약

| 조치 | 상태 | 시행 시각 | 검증 |
|------|------|----------|------|
| C2 IP 방화벽 차단 | 완료 | 10:30 | 차단 로그 확인 |
| C2 도메인 DNS Sinkhole | 완료 | 10:30 | nslookup 확인 |
| PARKJY-PC 격리 | 완료 | 10:45 | VLAN 999 이동 확인 |
| LEESH-PC 격리 | 완료 | 10:45 | VLAN 999 이동 확인 |
| DB서버 외부통신 차단 | 완료 | 10:45 | 방화벽 정책 확인 |
| parkjy 계정 비활성화 | 완료 | 11:00 | AD 상태 확인 |
| lee.sh 계정 비활성화 | 완료 | 11:00 | AD 상태 확인 |
| sa 계정 비밀번호 변경 | 완료 | 11:00 | SQL 접속 테스트 |
| KRBTGT 비밀번호 초기화 | 완료 | 11:00 | 1차 초기화 완료 |
| EDR IOC 등록 및 전사 스캔 | 완료 | 11:30 | 추가 감염 없음 |
| 서버→외부 직접통신 차단 | 완료 | 14:00 | 정책 적용 확인 |
| RDP 점프서버 경유 강제 | 완료 | 14:00 | 정책 적용 확인 |
