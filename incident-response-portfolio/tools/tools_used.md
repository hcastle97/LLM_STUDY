# 사용 도구 및 기법

## Operation Dark Vine 대응에 사용된 도구와 분석 기법

---

## 1. 로그 분석

### 1.1 Splunk

SIEM 플랫폼으로 Windows Security, Sysmon, 방화벽, IDS 로그를 통합 분석했다.

**주요 쿼리:**

```spl
# C2 서버 통신 이력 조회
index=firewall dest_ip="45.77.128.93" OR dest_ip="103.45.67.221"
| stats count by src_ip, dest_ip, dest_port, _time
| sort -_time

# PowerShell 인코딩 실행 탐지
index=sysmon EventCode=1 Image="*powershell.exe"
  CommandLine="*-enc*" OR CommandLine="*-encodedcommand*"
| table _time, Computer, User, ParentImage, CommandLine

# 비정상 프로세스 체인 탐지 (HWP → PostScript → cmd)
index=sysmon EventCode=1 ParentImage="*gbb.exe"
| table _time, Computer, User, Image, CommandLine, ParentImage

# LSASS 접근 탐지 (Mimikatz 행위)
index=sysmon EventCode=10 TargetImage="*lsass.exe"
  GrantedAccess IN ("0x1010", "0x1410", "0x1038")
| table _time, Computer, SourceImage, TargetImage, GrantedAccess

# 서버 서브넷에서 외부로의 비정상 통신
index=firewall src_ip="10.10.20.*" dest_ip!="10.*"
| stats sum(bytes_sent) as total_bytes by src_ip, dest_ip, dest_port
| where total_bytes > 1000000
| sort -total_bytes

# RDP 내부 이동 탐지 (업무 외 시간)
index=winsecurity EventCode=4624 LogonType=10
| where date_hour < 9 OR date_hour > 18
| stats count by src_ip, TargetUserName, Computer

# 도메인 관리자 계정 비정상 로그온
index=winsecurity EventCode=4624
  (TargetUserName="lee.sh" OR TargetUserName="administrator")
  LogonType IN (3, 10)
| stats count by src_ip, TargetUserName, Computer, LogonType
```

### 1.2 ELK Stack (Elasticsearch + Logstash + Kibana)

```json
// Elasticsearch 쿼리: C2 비콘 패턴 분석
GET firewall-*/_search
{
  "query": {
    "bool": {
      "must": [
        {"term": {"dest_ip": "45.77.128.93"}},
        {"term": {"dest_port": 443}},
        {"range": {"@timestamp": {"gte": "2024-11-18", "lte": "2024-11-25"}}}
      ]
    }
  },
  "aggs": {
    "beacon_intervals": {
      "date_histogram": {
        "field": "@timestamp",
        "fixed_interval": "10m"
      }
    }
  }
}
```

### 1.3 Windows Event Viewer / PowerShell

```powershell
# 특정 시간대 프로세스 생성 이벤트 조회
Get-WinEvent -FilterHashtable @{
    LogName='Security';
    Id=4688;
    StartTime='2024-11-18 09:45:00';
    EndTime='2024-11-18 10:00:00'
} | Select-Object TimeCreated, @{N='User';E={$_.Properties[1].Value}},
    @{N='Process';E={$_.Properties[5].Value}},
    @{N='CommandLine';E={$_.Properties[8].Value}}

# 로그온 실패 이력 조회
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} |
    Where-Object {$_.Properties[19].Value -eq '10.10.10.112'} |
    Select-Object TimeCreated, @{N='TargetUser';E={$_.Properties[5].Value}},
    @{N='SourceIP';E={$_.Properties[19].Value}}

# Sysmon 네트워크 연결 조회
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3} |
    Where-Object {$_.Properties[14].Value -eq '45.77.128.93'} |
    Select-Object TimeCreated, @{N='Image';E={$_.Properties[4].Value}},
    @{N='DestIP';E={$_.Properties[14].Value}},
    @{N='DestPort';E={$_.Properties[16].Value}}
```

---

## 2. 네트워크 분석

### 2.1 Wireshark

```
# C2 트래픽 필터
ip.addr == 45.77.128.93 || ip.addr == 103.45.67.221

# HTTPS C2 비콘 (TLS Client Hello)
tls.handshake.type == 1 && ip.dst == 45.77.128.93

# JA3 핑거프린트 확인
tls.handshake.ja3 == "72a589da586844d7f0818ce684948eea"

# 대용량 데이터 전송 세션 (50MB 이상)
tcp.stream && ip.src == 10.10.20.50 && ip.dst == 45.77.128.93

# PsExec SMB 트래픽
smb2 && ip.src == 10.10.10.87 && ip.dst == 10.10.20.10
smb2.filename contains "PSEXESVC"

# RDP 트래픽
tcp.port == 3389 && ip.src == 10.10.10.112

# DNS 쿼리 (C2 도메인)
dns.qry.name contains "darkcloud" || dns.qry.name contains "cloudfront-cdn"

# TLS 인증서 정보 확인
tls.handshake.type == 11 && ip.src == 45.77.128.93
```

### 2.2 Zeek

```zeek
# conn.log에서 C2 통신 추출
cat conn.log | zeek-cut ts id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes | \
  awk '$4 == "45.77.128.93"' | sort -t$'\t' -k1

# dns.log에서 의심 도메인 조회
cat dns.log | zeek-cut ts id.orig_h query answers | \
  grep -E "darkcloud|cloudfront-cdn"

# ssl.log에서 C2 인증서 정보
cat ssl.log | zeek-cut ts id.orig_h id.resp_h server_name subject issuer ja3 ja3s | \
  awk '$4 ~ /darkcloud/'

# 비콘 간격 분석 스크립트
cat conn.log | zeek-cut ts id.orig_h id.resp_h id.resp_p | \
  awk '$3 == "45.77.128.93" && $4 == "443"' | \
  awk 'NR>1{print $1-prev}{prev=$1}'
```

### 2.3 NetworkMiner

```
사용 목적: PCAP에서 파일 추출, 호스트 프로파일링
분석 항목:
- 전송된 파일 추출 (update.dat 페이로드)
- 호스트별 통신 프로파일
- DNS 질의 목록
- SSL 인증서 추출
```

---

## 3. 메모리 포렌식

### 3.1 Volatility 3

```bash
# 프로세스 목록
volatility3 -f parkjy_memdump.raw windows.pslist

# 프로세스 트리 (부모-자식 관계)
volatility3 -f parkjy_memdump.raw windows.pstree

# 네트워크 연결 (C2 연결 확인)
volatility3 -f parkjy_memdump.raw windows.netscan

# 악성 코드 인젝션 탐지 (RWX 메모리)
volatility3 -f parkjy_memdump.raw windows.malfind

# 커맨드라인 인자 확인
volatility3 -f parkjy_memdump.raw windows.cmdline

# DLL 목록 (특정 프로세스)
volatility3 -f parkjy_memdump.raw windows.dlllist --pid 4488

# 레지스트리 Run 키 확인
volatility3 -f parkjy_memdump.raw windows.registry.printkey \
  --key "Software\Microsoft\Windows\CurrentVersion\Run"

# 프로세스 메모리 덤프 (악성코드 추출)
volatility3 -f parkjy_memdump.raw windows.dumpfiles --pid 4488

# 문자열 추출
volatility3 -f parkjy_memdump.raw windows.strings --pid 4488 | \
  grep -iE "darkcloud|api-service|vinerat|beacon"

# 핸들 목록 (뮤텍스, 파일 등)
volatility3 -f parkjy_memdump.raw windows.handles --pid 4488

# 서비스 목록 (PsExec 서비스 확인)
volatility3 -f parkjy_memdump.raw windows.svcscan | grep -i psexe
```

### 3.2 WinPMem (메모리 덤프 수집)

```bash
# 관리자 권한으로 실행
winpmem_mini_x64.exe parkjy_memdump.raw

# 메모리 무결성 해시 생성
certutil -hashfile parkjy_memdump.raw SHA256
```

---

## 4. 악성코드 분석

### 4.1 정적 분석 도구

```bash
# 파일 기본 정보
file update.exe
exiftool update.exe

# PE 구조 분석
pestudio update.exe
pe-bear update.exe

# 문자열 추출
strings -n 6 update.exe | grep -iE "http|api|dark|vine|beacon"
strings -el update.exe  # UTF-16LE 문자열

# 해시값 계산
md5sum update.exe
sha256sum update.exe
ssdeep update.exe  # 퍼지 해싱

# YARA 스캔
yara -s VineRAT.yar update.exe

# 임포트 테이블 분석
rabin2 -i update.exe | grep -E "Ws2_32|WinInet|Crypt"
```

### 4.2 동적 분석 도구

```
도구: Any.Run, Joe Sandbox, Cuckoo Sandbox

분석 환경:
- Windows 10 22H2 가상머신 (네트워크 격리)
- FakeNet-NG (C2 통신 시뮬레이션)
- Process Monitor, Process Explorer
- Regshot (레지스트리 변경 추적)
- API Monitor (API 호출 추적)

관찰 행위:
1. %TEMP% 경로에 자기 복사
2. HKCU Run 키 등록
3. 작업 스케줄러 등록
4. C2 서버로 HTTPS 비콘
5. lsass.exe 메모리 접근 시도
```

### 4.3 IDA Pro / x64dbg

```
분석 항목:
- main() 함수에서 C2 URL 복호화 로직 식별
- XOR 키 0x5A로 C2 도메인 인코딩 확인
- WinINet API를 통한 HTTPS 통신 구현
- CreateRemoteThread를 이용한 프로세스 인젝션
- 비콘 간격 설정: beacon_interval=1200 (20분), beacon_jitter=0.4
```

---

## 5. 위협 인텔리전스

### 5.1 MITRE ATT&CK Navigator

```
사용 목적: 공격 TTP 시각화 및 방어 갭 분석
적용:
- DarkVine 그룹의 ATT&CK 기법 레이어 생성
- 현재 탐지 커버리지 레이어와 오버레이
- 탐지 갭 식별 → 개선 과제 도출
```

### 5.2 VirusTotal

```
조회 항목:
- update.exe SHA256 해시 → 탐지율 확인
- svchost_helper.exe SHA256 해시
- C2 IP (45.77.128.93) → 연관 악성코드 확인
- C2 도메인 (darkcloud.live) → 관계 그래프 분석
```

### 5.3 AlienVault OTX

```
사용 목적:
- IOC Pulse 생성 및 커뮤니티 공유
- 유사 공격 캠페인 연관 분석
- 위협 그룹 행동 패턴 비교
```

---

## 6. 디스크 포렌식

### 6.1 FTK Imager

```
사용 목적: 감염 PC 디스크 이미지 생성 (증거 보전)
형식: E01 (EnCase 형식)
무결성: SHA256 해시 검증

이미징 대상:
- PARKJY-PC C: 드라이브 (256 GB SSD)
- LEESH-PC C: 드라이브 (512 GB SSD)
```

### 6.2 Autopsy

```
분석 항목:
- 파일 타임라인 분석 (MFT 타임스탬프)
- 삭제된 파일 복구 (악성코드 초기 버전)
- 브라우저 히스토리 (피싱 메일 접근 시점)
- 프리패치 파일 분석 (실행 이력)
- $MFT, $LogFile, $UsnJrnl 분석
```

---

## 7. 대응 플랫폼

### 7.1 TheHive

```
사용 목적: 침해사고 케이스 관리
활용:
- 인시던트 케이스 생성 및 추적
- 태스크 할당 (분석관별)
- Observable(IOC) 등록 및 분석기 연동
- 타임라인 기록
```

### 7.2 MISP (Malware Information Sharing Platform)

```
사용 목적: IOC 공유 및 위협 인텔리전스 관리
활용:
- DarkVine 이벤트 생성
- IOC Attribute 등록 (IP, 도메인, 해시, YARA)
- 금융 ISAC 및 KISA와 IOC 공유 (TLP:AMBER)
- 관련 이벤트 상관분석
```

---

## 8. 도구별 분석 단계 매핑

| 대응 단계 | 사용 도구 | 주요 활동 |
|----------|----------|----------|
| **탐지** | Splunk (SIEM), Suricata (IDS), CrowdStrike (EDR) | 이상 트래픽 탐지, IDS 알림 확인 |
| **분석** | Splunk, Wireshark, Zeek, Volatility3, IDA Pro | 로그 상관분석, 네트워크/메모리 포렌식, 악성코드 분석 |
| **차단** | 방화벽 (Palo Alto), DNS Sinkhole, EDR | IP/도메인 차단, 네트워크 격리, IOC 차단 |
| **제거** | CrowdStrike, OS 재설치, AD 그룹 정책 | 악성코드 제거, 비밀번호 변경, 잔여물 클린업 |
| **복구** | 시스템 재설치, DB 보안 설정 | 클린 빌드, 보안 설정 강화 |
| **사후분석** | MITRE ATT&CK Navigator, TheHive, MISP | TTP 분석, 보고서 작성, IOC 공유 |
