# 메모리 포렌식 분석 보고서

## 분석 개요

| 항목 | 내용 |
|------|------|
| 분석 도구 | Volatility 3.2 |
| 덤프 도구 | WinPMem 4.0 |
| 대상 시스템 | PARKJY-PC (10.10.10.112) |
| 덤프 시각 | 2024-11-25 10:30 KST (인시던트 대응 중) |
| 메모리 크기 | 16 GB |
| OS | Windows 10 Pro 22H2 (Build 19045) |
| 프로파일 | Win10x64_19041 |

---

## 1. 프로세스 분석 (windows.pslist / windows.pstree)

### 1.1 의심 프로세스 트리

```
volatility3 -f parkjy_memdump.raw windows.pstree

PID    PPID   Name                    CreateTime
----   -----  ----------------------  --------------------------
...
4488   2340   update.exe              2024-11-18 00:47:41 UTC
 └ 6712  4488  svchost_helper.exe     2024-11-18 00:47:55 UTC
    └ 8844 6712 cmd.exe               2024-11-20 05:35:20 UTC
...
```

### 1.2 의심 프로세스 상세

**update.exe (PID: 4488)**
```
volatility3 -f parkjy_memdump.raw windows.pslist --pid 4488

PID   PPID  ImageFileName   Offset          Threads Handles SessionId
4488  2340  update.exe      0x9a0c1e3f7080  8       147     1

분석 결과:
- 부모 프로세스: powershell.exe (PID 2340) → 비정상
- 경로: C:\Users\parkjy\AppData\Local\Temp\update.exe
- 디지털서명: 없음
- 8개 스레드 활성 → RAT 기능별 스레드 (C2, 키로깅, 스크린샷 등)
```

**svchost_helper.exe (PID: 6712)**
```
volatility3 -f parkjy_memdump.raw windows.pslist --pid 6712

PID   PPID  ImageFileName        Offset          Threads Handles SessionId
6712  4488  svchost_helper.exe   0x9a0c1e4a2040  6       112     1

분석 결과:
- 부모 프로세스: update.exe (PID 4488)
- 경로: C:\Users\parkjy\AppData\Roaming\Microsoft\svchost_helper.exe
- 정상 svchost.exe와 유사한 이름이나 경로 상이 → 위장
- 정상 svchost.exe는 C:\Windows\System32\에 위치
```

---

## 2. 네트워크 연결 분석 (windows.netscan)

```
volatility3 -f parkjy_memdump.raw windows.netscan

Offset           Proto  LocalAddr        LocalPort  ForeignAddr      ForeignPort  State       PID   Owner
0x9a0c1e5f1010   TCPv4  10.10.10.112     49852      45.77.128.93     443          ESTABLISHED 4488  update.exe
0x9a0c1e6a2030   TCPv4  10.10.10.112     50778      45.77.128.93     443          CLOSE_WAIT  4488  update.exe
0x9a0c1e7b3050   TCPv4  10.10.10.112     55001      103.45.67.221    443          CLOSE_WAIT  4488  update.exe
0x9a0c1e8c4070   TCPv4  10.10.10.112     51234      10.10.10.87      3389         CLOSE_WAIT  1234  mstsc.exe

분석 결과:
- update.exe가 45.77.128.93:443으로 활성 연결 유지 (C2 비콘)
- 103.45.67.221:443 연결 흔적 (Fallback C2)
- 내부 10.10.10.87:3389 RDP 연결 흔적
```

---

## 3. 코드 인젝션 분석 (windows.malfind)

```
volatility3 -f parkjy_memdump.raw windows.malfind

PID   Process         Start            End              Tag   Protection        Hexdump
4488  update.exe      0x00000180a000   0x00000180c000   VadS  PAGE_EXECUTE_RW   
  4d 5a 90 00 03 00 00 00  MZ......
  04 00 00 00 ff ff 00 00  ........

6712  svchost_helper  0x000001a0b000   0x000001a0e000   VadS  PAGE_EXECUTE_RW
  4d 5a 90 00 03 00 00 00  MZ......
  04 00 00 00 ff ff 00 00  ........

분석 결과:
- 두 프로세스 모두 PAGE_EXECUTE_READWRITE 권한의 메모리 영역 발견
- MZ 헤더 존재 → PE 파일이 메모리에 인젝션된 것으로 판단
- 정상 프로세스에서는 볼 수 없는 패턴
```

---

## 4. 레지스트리 분석 (windows.registry)

```
volatility3 -f parkjy_memdump.raw windows.registry.printkey \
  --key "Software\Microsoft\Windows\CurrentVersion\Run"

Key: Software\Microsoft\Windows\CurrentVersion\Run
Last Write: 2024-11-18 00:47:56 UTC

Values:
  WindowsUpdateHelper    REG_SZ    C:\Users\parkjy\AppData\Roaming\Microsoft\svchost_helper.exe
  SecurityHealth         REG_SZ    %windir%\system32\SecurityHealthSystray.exe  (정상)
  OneDrive              REG_SZ    "C:\Users\parkjy\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background  (정상)

분석 결과:
- "WindowsUpdateHelper" 값이 2024-11-18에 추가됨
- 악성코드(svchost_helper.exe)의 지속성 메커니즘 확인
```

---

## 5. 커맨드라인 히스토리 (windows.cmdline)

```
volatility3 -f parkjy_memdump.raw windows.cmdline

PID   Process              Args
4488  update.exe           "C:\Users\parkjy\AppData\Local\Temp\update.exe"
6712  svchost_helper.exe   "C:\Users\parkjy\AppData\Roaming\Microsoft\svchost_helper.exe"
2340  powershell.exe       powershell.exe -nop -w hidden -enc SQBFAF...
9012  cmd.exe              cmd.exe /c powershell.exe -nop -w hidden -enc SQBFAF...
```

---

## 6. DLL 분석 (windows.dlllist)

```
volatility3 -f parkjy_memdump.raw windows.dlllist --pid 4488

PID   Process     Base             Size    Name               Path
4488  update.exe  0x7ff6a8c00000   0x5a000 update.exe         C:\Users\parkjy\AppData\Local\Temp\update.exe
4488  update.exe  0x7ffd12340000   0x1f8000 ntdll.dll         C:\Windows\System32\ntdll.dll
4488  update.exe  0x7ffd0abc0000   0x12f000 KERNEL32.DLL      C:\Windows\System32\KERNEL32.DLL
4488  update.exe  0x7ffd09870000   0x2cc000 KERNELBASE.dll    C:\Windows\System32\KERNELBASE.dll
4488  update.exe  0x7ffd0a200000   0x9e000  WS2_32.dll        C:\Windows\System32\WS2_32.dll
4488  update.exe  0x7ffd08f40000   0x1a2000 WININET.dll       C:\Windows\System32\WININET.dll
4488  update.exe  0x7ffd07e30000   0x57000  CRYPT32.dll       C:\Windows\System32\CRYPT32.dll

주목할 DLL:
- WS2_32.dll: 네트워크 소켓 통신 (C2 연결)
- WININET.dll: HTTP/HTTPS 통신 (C2 프로토콜)
- CRYPT32.dll: 암호화 기능 (데이터 인코딩)
```

---

## 7. 추출된 아티팩트

### 7.1 덤프된 실행 파일

```
volatility3 -f parkjy_memdump.raw windows.dumpfiles --pid 4488

파일명: update.exe
크기: 368,640 bytes
MD5: a3f5b8c2d1e4f6a7b8c9d0e1f2a3b4c5
SHA256: e7d3f1a2b4c6d8e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4

파일명: svchost_helper.exe
크기: 352,256 bytes
MD5: b4c6d8e0f1a2b3c4d5e6f7a8b9c0d1e2
SHA256: a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2
```

### 7.2 메모리 내 문자열 추출 (주요)

```
volatility3 -f parkjy_memdump.raw windows.strings --pid 4488 | grep -i "dark\|api-service\|upload\|beacon"

api-service.darkcloud.live
cdn-storage.darkcloud.live
cdn-assets.cloudfront-cdn.xyz
/api/v2/status
/api/v2/upload
/assets/update.dat
VineRAT v2.1
beacon_interval=1200
beacon_jitter=0.4
```

---

## 8. 분석 결론

| 항목 | 결과 |
|------|------|
| 악성 프로세스 | update.exe (PID 4488), svchost_helper.exe (PID 6712) |
| 악성코드 유형 | 커스텀 RAT (VineRAT v2.1) |
| C2 서버 | 45.77.128.93, 103.45.67.221 |
| 지속성 | Registry Run Key, Scheduled Task |
| 인젝션 | Process Hollowing (MZ 헤더 in RWX 메모리) |
| 네트워크 | HTTPS C2 (20~40분 비콘 간격) |
