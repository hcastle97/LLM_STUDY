# 2단계: 심층 분석

## 1. 분석 목표

- 최초 감염 벡터 규명
- 공격 타임라인 재구성
- 전체 영향 범위(Scope) 확정
- 공격자의 TTP(전술, 기법, 절차) 파악
- 유출 데이터 범위 확인

---

## 2. 로그 상관분석

### 2.1 최초 감염 호스트 분석 (10.10.10.112 - PARKJY-PC)

**SIEM 상관분석 쿼리:**
```
index=wineventlog host="PARKJY-PC" EventCode=4688
earliest="2024-11-18T09:00:00" latest="2024-11-18T10:00:00"
| table _time, New_Process_Name, Creator_Process_Name, Process_Command_Line
| sort _time
```

**발견된 프로세스 체인:**
```
09:47:23  explorer.exe → hwp.exe (2024_하반기_연봉협상_안내문.hwp 열기)
09:47:31  hwp.exe → gbb.exe (한글 PostScript 엔진)
09:47:33  gbb.exe → cmd.exe → powershell.exe (-nop -w hidden -enc ...)
09:47:41  powershell.exe → update.exe (악성코드 드롭 & 실행)
```

**분석 결과:**
- 한글(HWP) 문서 내 악성 PostScript를 통한 코드 실행
- PowerShell로 외부 서버에서 2단계 페이로드 다운로드
- `gbb.exe` → `cmd.exe` 프로세스 생성은 HWP 문서 익스플로잇의 전형적 패턴

### 2.2 피싱 메일 추적

**Exchange 메일 로그 분석:**
```
발신: hr-notice@kdf-benefits.com
수신: park.jy@kdf.co.kr
시각: 2024-11-18 08:32:15 KST
제목: [긴급] 2024년 하반기 연봉협상 안내 - 11/20까지 확인 요청
첨부: 2024_하반기_연봉협상_안내문.hwp (487 KB)

메일 헤더 분석:
- Received: from mail-relay.darkcloud[.]live (45.77.128.93)
- SPF: fail (kdf-benefits.com 도메인에 SPF 미설정)
- DKIM: 미적용
- 발신 도메인 kdf-benefits.com: 2024-10-10 등록, Namecheap
  → 회사 도메인(kdf.co.kr)과 유사한 사칭 도메인
```

### 2.3 Sysmon 로그 심층 분석

**네트워크 연결 (Sysmon Event ID 3):**
```
09:47:35  powershell.exe → 45.77.128.93:443 (페이로드 다운로드)
09:47:43  update.exe → 45.77.128.93:443 (최초 C2 비콘)
```

**파일 생성 (Sysmon Event ID 11):**
```
09:47:40  C:\Users\parkjy\AppData\Local\Temp\update.exe (PowerShell이 생성)
09:47:55  C:\Users\parkjy\AppData\Roaming\Microsoft\svchost_helper.exe (update.exe가 생성)
```

**레지스트리 수정 (Sysmon Event ID 13):**
```
09:47:56  HKCU\...\Run\WindowsUpdateHelper = svchost_helper.exe (지속성 확보)
```

---

## 3. 내부 이동 경로 분석

### 3.1 10.10.10.112 → 10.10.10.87 (RDP)

**탐지 근거:**
```
[Windows Security - LEESH-PC]
EventID 4624 (로그온 성공)
  시각: 2024-11-20 14:23:12
  LogonType: 10 (RemoteInteractive = RDP)
  TargetUserName: lee.sh
  IpAddress: 10.10.10.112

선행 이벤트:
  EventID 4625 (로그온 실패) × 3건
  → administrator, admin, lee.sh 계정으로 순차 시도
  → 탈취된 자격증명 테스트 패턴
```

### 3.2 자격증명 탈취 (Mimikatz)

**탐지 근거:**
```
[Sysmon - LEESH-PC]
Event ID 10 (Process Access)
  시각: 2024-11-20 14:35:22
  SourceImage: C:\Windows\Temp\m.exe
  TargetImage: C:\Windows\System32\lsass.exe
  GrantedAccess: 0x1010
  → LSASS 프로세스 메모리 접근 = Mimikatz 실행 패턴

Event ID 8 (CreateRemoteThread)
  SourceImage: C:\Windows\Temp\m.exe → TargetImage: lsass.exe
  → LSASS에 원격 스레드 생성 = 자격증명 덤프 시도
```

**탈취된 자격증명:**
- `KDF\parkjy` - 일반 사용자 (인사팀)
- `KDF\lee.sh` - **Domain Admins 그룹 멤버** (IT인프라팀)

### 3.3 10.10.10.87 → 10.10.20.10 (PsExec)

**탐지 근거:**
```
[Windows Security - KDF-DC01]
EventID 4624
  시각: 2024-11-21 10:12:33
  LogonType: 3 (Network)
  TargetUserName: lee.sh
  IpAddress: 10.10.10.87
  AuthenticationPackageName: NTLM

EventID 4672 (특수 권한 할당)
  → SeDebugPrivilege, SeBackupPrivilege 등 → Domain Admin 권한 확인

EventID 7045 (서비스 설치)
  ServiceName: PSEXESVC
  ServiceFileName: %SystemRoot%\PSEXESVC.exe
  → PsExec 사용 증거
```

### 3.4 10.10.20.10 → 10.10.20.50 (DB 접근)

**탐지 근거:**
```
[Windows Security - KDF-DB01]
EventID 4624
  시각: 2024-11-23 23:10:05
  TargetUserName: lee.sh
  IpAddress: 10.10.20.10

EventID 4688
  시각: 2024-11-23 23:14:22
  NewProcessName: sqlcmd.exe
  CommandLine: sqlcmd -S 10.10.20.50 -U sa -P [REDACTED]
    -Q "SELECT * FROM KDF_PROD.dbo.Transactions WHERE TransDate > '2024-01-01'"
    -o C:\Temp\export.csv

  시각: 2024-11-24 01:30:11
  NewProcessName: 7za.exe
  CommandLine: 7za.exe a -pDV2024! -v50m C:\Temp\data.7z C:\Temp\export.csv
```

---

## 4. 공격 체인 재구성

```
[11/18 08:32] 피싱 메일 수신 (park.jy@kdf.co.kr)
        │
[11/18 09:47] HWP 문서 열기 → PostScript → PowerShell → update.exe 실행
        │
[11/18 09:47] C2 비콘 시작 (45.77.128.93:443, 20~40분 간격)
        │
[11/18 09:47] 지속성 확보 (Registry Run Key + 작업 스케줄러)
        │
        │ ← 2일 경과 (정찰 및 내부 정보 수집)
        │
[11/20 14:23] RDP로 이승호 PC (10.10.10.87) 접근
        │
[11/20 14:35] Mimikatz로 자격증명 덤프 → Domain Admin(lee.sh) 획득
        │
        │ ← 1일 경과
        │
[11/21 10:12] PsExec으로 AD DC (10.10.20.10) 접근
        │
        │ ← 2일 경과 (추가 정찰, DB 접근 경로 탐색)
        │
[11/23 23:10] DB서버 (10.10.20.50) 접근
        │
[11/23 23:14] SQL 쿼리로 고객 거래 데이터 추출 (약 85만건)
        │
[11/24 01:30] 데이터 압축 (7z, 암호화, 50MB 분할)
        │
[11/24 02:00~04:30] HTTPS로 C2 서버에 데이터 유출 (132 MB)
        │
[11/25 09:15] SOC에서 탐지
```

---

## 5. 영향 범위 최종 확정

### 5.1 감염/침해된 호스트

| 호스트 | IP | 역할 | 침해 유형 | 발견 일시 |
|--------|-----|------|----------|----------|
| PARKJY-PC | 10.10.10.112 | 업무 PC (인사팀) | RAT 감염 (VineRAT) | 11/18 09:47 |
| LEESH-PC | 10.10.10.87 | 업무 PC (IT인프라) | RAT 감염 + 자격증명 탈취 | 11/20 14:23 |
| KDF-DC01 | 10.10.20.10 | AD 도메인 컨트롤러 | PsExec 접근, 명령 실행 | 11/21 10:12 |
| KDF-DB01 | 10.10.20.50 | DB서버 | 데이터 유출 | 11/23 23:10 |

### 5.2 탈취된 자격증명

| 계정 | 권한 | 사용처 |
|------|------|--------|
| KDF\parkjy | Domain Users | 최초 감염 PC |
| KDF\lee.sh | Domain Admins | 내부 이동, DC/DB 접근 |
| sa (SQL) | sysadmin | DB 데이터 접근 |

### 5.3 유출 데이터

| 항목 | 내용 |
|------|------|
| 데이터베이스 | KDF_PROD.dbo.Transactions |
| 레코드 수 | 약 850,000건 |
| 기간 | 2024-01-01 이후 거래 |
| 포함 필드 | 카드번호, 거래금액, 가맹점 정보, 거래일시 |
| 유출량 | 132 MB (압축 후) |
| 유출 시각 | 2024-11-24 02:00 ~ 04:30 KST |

---

## 6. MITRE ATT&CK 매핑

| Tactic | Technique | ID | 근거 |
|--------|-----------|-----|------|
| Initial Access | Spearphishing Attachment | T1566.001 | HWP 첨부 피싱 메일 |
| Execution | PowerShell | T1059.001 | Base64 인코딩 PowerShell |
| Execution | User Execution | T1204.002 | 사용자가 HWP 문서 실행 |
| Persistence | Registry Run Keys | T1547.001 | WindowsUpdateHelper 키 |
| Persistence | Scheduled Task | T1053.005 | UpdateCheck 작업 |
| Defense Evasion | Process Injection | T1055.012 | Process Hollowing |
| Defense Evasion | Masquerading | T1036.005 | svchost_helper.exe 위장 |
| Credential Access | LSASS Memory | T1003.001 | Mimikatz(m.exe) 사용 |
| Discovery | Domain Account | T1087.002 | net group 명령 |
| Lateral Movement | RDP | T1021.001 | parkjy-PC → leesh-PC |
| Lateral Movement | SMB/Admin Shares | T1021.002 | PsExec(ADMIN$) |
| Collection | Data from Local System | T1005 | sqlcmd로 DB 쿼리 |
| Exfiltration | Archive via Utility | T1560.001 | 7za.exe 압축 |
| Exfiltration | Over C2 Channel | T1041 | HTTPS C2 경유 유출 |
| C2 | Encrypted Channel | T1071.001 | HTTPS + XOR + Base64 |
