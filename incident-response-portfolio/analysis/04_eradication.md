# 4단계: 제거 (Eradication)

## 1. 제거 목표

- 감염 호스트에서 모든 악성코드 완전 제거
- 공격자의 지속성 메커니즘 완전 제거
- 추가 백도어 존재 여부 점검
- 침해된 시스템의 무결성 확보

---

## 2. 호스트별 제거 작업

### 2.1 PARKJY-PC (10.10.10.112) - 최초 감염 호스트

**판정: 재설치 (Reimage)**

감염 기간이 7일(11/18~11/25)로 길고, 커스텀 RAT가 설치된 최초 감염 호스트이므로
클린 이미지로 재설치를 결정했다.

**포렌식 이미지 보전 후 제거 절차:**

```
1. 디스크 포렌식 이미지 획득 (FTK Imager)
   - 물리 디스크 전체 이미지: parkjy_disk.E01
   - SHA256: [포렌식 이미지 해시]
   - Chain of Custody 문서 작성

2. 클린 OS 재설치
   - Windows 10 Pro 22H2 (최신 패치 적용 이미지)
   - 사내 표준 SOE(Standard Operating Environment) 적용
   - 한글 오피스 최신 버전 설치 (보안 패치 포함)

3. 보안 에이전트 설치
   - CrowdStrike Falcon 에이전트
   - Sysmon (최신 config 적용)
   - 사내 DLP 에이전트

4. 사용자 데이터 복원
   - 백업으로부터 문서 파일만 선별 복원
   - 복원 파일 전수 악성코드 검사 후 반환
```

### 2.2 LEESH-PC (10.10.10.87) - 2차 감염 호스트

**판정: 재설치 (Reimage)**

Domain Admin 자격증명이 탈취된 호스트이므로 재설치를 결정했다.

```
1. 디스크 포렌식 이미지 획득
2. 클린 OS 재설치
3. 추가 확인 사항:
   - C:\Windows\Temp\m.exe (Mimikatz) 존재 → 디스크 이미지에서 확인
   - RAT 추가 설치 여부 → Autoruns 분석으로 확인
   - 결과: update.exe 복사본 발견, 추가 RAT 미발견
```

### 2.3 KDF-DC01 (10.10.20.10) - 도메인 컨트롤러

**판정: 정밀 점검 후 클린업**

DC 재설치는 서비스 영향이 크므로, 정밀 점검 후 클린업 방식으로 진행했다.

**점검 항목 및 결과:**

```
1. 서비스 점검
   [점검] PSEXESVC 서비스 잔존 여부
   sc query PSEXESVC
   → 결과: 서비스 존재 (demand start, stopped)
   [조치] sc delete PSEXESVC
   → 삭제 완료

2. 파일 점검
   [점검] PSEXESVC.exe 파일 잔존
   dir C:\Windows\PSEXESVC.exe
   → 결과: 파일 존재 (142,848 bytes)
   [조치] del C:\Windows\PSEXESVC.exe
   → 삭제 완료

   [점검] 추가 악성 파일
   - C:\Windows\Temp\ 디렉토리 전수 검사
   - %APPDATA%, %LOCALAPPDATA% 디렉토리 검사
   → 결과: 추가 악성 파일 미발견

3. 스케줄러 점검
   schtasks /query /fo LIST /v | findstr /i "update\|svchost_helper\|dark"
   → 결과: 의심 작업 미발견

4. 레지스트리 점검
   reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
   reg query HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
   → 결과: 의심 항목 미발견

5. 사용자 계정 점검
   net user /domain | findstr /v "^The\|^User\|^---\|^$"
   → 결과: 비인가 계정 미발견

6. Group Policy 점검
   gpresult /r
   → 결과: 비인가 GPO 미발견

7. AD 복제 무결성 점검
   repadmin /replsummary
   dcdiag /v
   → 결과: 정상
```

### 2.4 KDF-DB01 (10.10.20.50) - DB서버

**판정: 정밀 점검 후 클린업**

```
1. 파일 점검
   [점검] 유출 관련 잔여 파일
   dir C:\Temp\
   → 결과:
     export.csv (130 MB) → 삭제
     data.7z.001 (50 MB) → 삭제 (유출 후 잔존)
     data.7z.002 (50 MB) → 삭제
     data.7z.003 (32 MB) → 삭제
     7za.exe (575 KB)    → 삭제
   [조치] 모든 파일 보안 삭제 (sdelete)

2. SQL Server 점검
   [점검] 비인가 계정 / 로그인
   SELECT name, type_desc, is_disabled FROM sys.server_principals
   → 결과: 비인가 계정 미발견, sa 계정 비활성화 확인

   [점검] 비정상 저장 프로시저 / 트리거
   SELECT * FROM sys.procedures WHERE create_date > '2024-11-18'
   → 결과: 미발견

   [점검] xp_cmdshell 활성화 여부
   EXEC sp_configure 'xp_cmdshell'
   → 결과: 비활성화 상태 (0)

3. 서비스 / 스케줄러 점검
   → 결과: 의심 항목 미발견

4. 네트워크 연결 점검
   netstat -ano | findstr "ESTABLISHED"
   → 결과: 정상 연결만 확인 (내부 앱서버 연결)
```

---

## 3. 지속성 메커니즘 완전 제거 확인

| 메커니즘 | 위치 | 상태 |
|----------|------|------|
| Registry Run Key | PARKJY-PC: HKCU\...\Run\WindowsUpdateHelper | 재설치로 제거 |
| Scheduled Task | PARKJY-PC: Microsoft\Windows\UpdateService\UpdateCheck | 재설치로 제거 |
| RAT 파일 (update.exe) | PARKJY-PC: %TEMP%\update.exe | 재설치로 제거 |
| RAT 파일 (svchost_helper.exe) | PARKJY-PC: %APPDATA%\Microsoft\ | 재설치로 제거 |
| Mimikatz (m.exe) | LEESH-PC: C:\Windows\Temp\m.exe | 재설치로 제거 |
| PsExec 서비스 | KDF-DC01: PSEXESVC | 수동 삭제 완료 |
| PsExec 파일 | KDF-DC01: C:\Windows\PSEXESVC.exe | 수동 삭제 완료 |
| 유출 잔여 파일 | KDF-DB01: C:\Temp\*.* | 보안 삭제 완료 |

---

## 4. 추가 백도어 점검

### 4.1 전사 IOC 스캔 결과

```
[CrowdStrike Falcon - 전사 스캔]
스캔 대상: 전 사내 엔드포인트 (약 500대)
스캔 항목:
  - VineRAT 파일 해시 (SHA256)
  - C2 도메인/IP 통신 이력
  - Mimikatz 관련 IOC
  - PsExec 비인가 사용

결과: 4대 호스트 외 추가 감염 없음
```

### 4.2 네트워크 스캔

```
[SIEM 쿼리 - 추가 C2 통신 점검]
index=firewall dest_ip IN ("45.77.128.93", "103.45.67.221")
  OR dest_host IN ("darkcloud.live", "cloudfront-cdn.xyz")
  earliest="2024-11-01" latest="2024-11-25"
| stats count by src_ip

결과:
  10.10.10.112: 127건 (이미 식별)
  10.10.20.50: 3건 (이미 식별)
  추가 호스트: 없음
```

---

## 5. 제거 완료 확인

| 호스트 | 조치 | 완료 시각 | 검증 방법 |
|--------|------|----------|----------|
| PARKJY-PC | 클린 이미지 재설치 | 11/25 18:00 | 부팅 후 EDR/Autoruns 점검 |
| LEESH-PC | 클린 이미지 재설치 | 11/25 18:00 | 부팅 후 EDR/Autoruns 점검 |
| KDF-DC01 | 수동 클린업 | 11/25 15:00 | 서비스/파일/계정 전수 점검 |
| KDF-DB01 | 수동 클린업 | 11/25 15:30 | 파일/SQL/연결 전수 점검 |
