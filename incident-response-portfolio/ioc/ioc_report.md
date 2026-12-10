# 침해지표(IOC) 보고서

## Operation Dark Vine - Indicators of Compromise

> 작성일: 2024-11-27
> 분류: TLP:AMBER (조직 내부 및 관계기관 공유 가능)
> 신뢰도: HIGH (자체 분석을 통해 확인된 지표)

---

## 1. 네트워크 IOC

### 1.1 IP 주소

| IP | 용도 | ASN | 위치 | 비고 |
|----|------|-----|------|------|
| 45.77.128[.]93 | Primary C2 서버 | AS20473 (Choopa/Vultr) | Tokyo, JP | api-service.darkcloud[.]live, cdn-storage.darkcloud[.]live |
| 103.45.67[.]221 | Fallback C2 서버 | AS135377 | Hong Kong, HK | cdn-assets.cloudfront-cdn[.]xyz |

### 1.2 도메인

| 도메인 | 용도 | 등록일 | Registrar |
|--------|------|--------|-----------|
| darkcloud[.]live | C2 인프라 | 2024-10-10 | Namecheap (WhoisGuard) |
| cloudfront-cdn[.]xyz | Fallback C2 | 2024-10-12 | Namecheap (WhoisGuard) |
| kdf-benefits[.]com | 피싱 메일 발송 도메인 | 2024-10-08 | Namecheap (WhoisGuard) |
| api-service.darkcloud[.]live | C2 비콘 엔드포인트 | - | 서브도메인 |
| cdn-storage.darkcloud[.]live | 페이로드 다운로드 | - | 서브도메인 |
| cdn-assets.cloudfront-cdn[.]xyz | Fallback C2 비콘 | - | 서브도메인 |

### 1.3 URL

| URL | 용도 |
|-----|------|
| hxxps://cdn-storage.darkcloud[.]live/assets/update.dat | 1차 페이로드 다운로드 |
| hxxps://api-service.darkcloud[.]live/api/v2/status | C2 체크인 (비콘) |
| hxxps://api-service.darkcloud[.]live/api/v2/upload | 데이터 유출 업로드 |

### 1.4 TLS 지문

| 유형 | 값 | 설명 |
|------|-----|------|
| JA3 (클라이언트) | `72a589da586844d7f0818ce684948eea` | VineRAT TLS 핑거프린트 |
| JA3S (서버) | `ae4edc6faf64d08308082ad26be60767` | C2 서버 TLS 핑거프린트 |
| SSL Serial | `03:a1:b2:c3:d4:e5:f6:a7:b8:c9` | C2 SSL 인증서 시리얼 |
| SSL Issuer | Let's Encrypt Authority X3 | |
| SSL Subject CN | api-service.darkcloud.live | |

---

## 2. 호스트 IOC

### 2.1 파일 해시

| 파일명 | MD5 | SHA256 | 크기 | 설명 |
|--------|-----|--------|------|------|
| 2024_하반기_연봉협상_안내문.hwp | `a3f5b8c2d1e4f6a7b8c9d0e1f2a3b4c5` | `e7d3f1a2b4c6...d3e4` | 487 KB | 악성 HWP 문서 (스피어피싱) |
| update.exe | `a3f5b8c2d1e4f6a7b8c9d0e1f2a3b4c5` | `e7d3f1a2b4c6d8e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4` | 368,640 B | VineRAT 본체 |
| svchost_helper.exe | `b4c6d8e0f1a2b3c4d5e6f7a8b9c0d1e2` | `a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2` | 352,256 B | VineRAT 지속성 모듈 |
| m.exe | `d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0` | `c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4` | 1,250,048 B | Mimikatz (이름 변경) |
| 7za.exe | (정상 7-Zip) | - | - | 데이터 압축 도구 (Living-off-the-Land) |

### 2.2 파일 경로

```
C:\Users\parkjy\Downloads\2024_하반기_연봉협상_안내문.hwp
C:\Users\parkjy\AppData\Local\Temp\update.exe
C:\Users\parkjy\AppData\Roaming\Microsoft\svchost_helper.exe
C:\Windows\Temp\m.exe
C:\Temp\export.csv
C:\Temp\data.7z.001
C:\Temp\data.7z.002
C:\Temp\data.7z.003
C:\Temp\7za.exe
C:\Windows\PSEXESVC.exe
```

### 2.3 레지스트리

```
키: HKCU\Software\Microsoft\Windows\CurrentVersion\Run
값: WindowsUpdateHelper
데이터: C:\Users\parkjy\AppData\Roaming\Microsoft\svchost_helper.exe
```

### 2.4 작업 스케줄러

```
이름: Microsoft\Windows\UpdateService\UpdateCheck
실행 주기: 매 4시간
실행 파일: C:\Users\parkjy\AppData\Roaming\Microsoft\svchost_helper.exe
```

### 2.5 서비스

```
서비스명: PSEXESVC
경로: %SystemRoot%\PSEXESVC.exe
유형: User Mode Service
시작: Demand Start
계정: LocalSystem
```

### 2.6 프로세스

```
의심 프로세스 체인:
hwp.exe → gbb.exe → cmd.exe → powershell.exe → update.exe → svchost_helper.exe

의심 프로세스명:
- update.exe (부모: powershell.exe)
- svchost_helper.exe (경로: %APPDATA%\Microsoft\, 정상 svchost.exe와 경로 상이)
- m.exe (Mimikatz, 경로: C:\Windows\Temp\)
```

---

## 3. 이메일 IOC

| 항목 | 값 |
|------|-----|
| 발신자 | hr-notice@kdf-benefits[.]com |
| 제목 | [긴급] 2024년 하반기 연봉협상 안내 - 11/20까지 확인 요청 |
| 첨부파일 | 2024_하반기_연봉협상_안내문.hwp |
| 발신 도메인 | kdf-benefits[.]com (정상 도메인 kdf.co.kr 사칭) |
| Reply-To | hr-notice@kdf-benefits[.]com |

---

## 4. 탐지 규칙

### 4.1 YARA 규칙 (VineRAT 탐지)

```yara
rule VineRAT_Dropper {
    meta:
        description = "Detects VineRAT custom RAT used by DarkVine APT group"
        author = "KDF IR Team"
        date = "2024-11-27"
        hash = "e7d3f1a2b4c6d8e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4"
        tlp = "AMBER"

    strings:
        $str_c2_1 = "api-service.darkcloud" ascii wide
        $str_c2_2 = "cdn-storage.darkcloud" ascii wide
        $str_c2_3 = "cloudfront-cdn.xyz" ascii wide
        $str_rat = "VineRAT" ascii
        $str_api_1 = "/api/v2/status" ascii
        $str_api_2 = "/api/v2/upload" ascii
        $str_beacon = "beacon_interval" ascii

        $xor_key = { 5A }
        $mz = { 4D 5A 90 00 }

        $pdb = "VineRAT" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 500KB and
        (
            (2 of ($str_c2_*)) or
            ($str_rat and any of ($str_api_*)) or
            (all of ($str_api_*) and $str_beacon)
        )
}

rule VineRAT_Persistence {
    meta:
        description = "Detects VineRAT persistence module (svchost_helper.exe)"
        author = "KDF IR Team"
        date = "2024-11-27"

    strings:
        $s1 = "svchost_helper" ascii wide
        $s2 = "WindowsUpdateHelper" ascii wide
        $s3 = "UpdateService\\UpdateCheck" ascii wide
        $api1 = "/api/v2/status" ascii
        $api2 = "beacon_jitter" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 500KB and
        (2 of ($s*)) and
        any of ($api*)
}
```

### 4.2 Suricata 규칙 (C2 통신 탐지)

```
# VineRAT C2 비콘 탐지 (HTTPS SNI 기반)
alert tls $HOME_NET any -> $EXTERNAL_NET 443 (
    msg:"ET TROJAN VineRAT C2 Beacon (darkcloud.live)";
    tls.sni; content:"darkcloud.live";
    flow:established,to_server;
    classtype:trojan-activity;
    sid:9000010; rev:1;
)

alert tls $HOME_NET any -> $EXTERNAL_NET 443 (
    msg:"ET TROJAN VineRAT Fallback C2 (cloudfront-cdn.xyz)";
    tls.sni; content:"cloudfront-cdn.xyz";
    flow:established,to_server;
    classtype:trojan-activity;
    sid:9000011; rev:1;
)

# C2 IP 직접 탐지
alert ip $HOME_NET any -> 45.77.128.93 any (
    msg:"ET TROJAN VineRAT C2 IP (45.77.128.93)";
    classtype:trojan-activity;
    sid:9000012; rev:1;
)

alert ip $HOME_NET any -> 103.45.67.221 any (
    msg:"ET TROJAN VineRAT Fallback C2 IP (103.45.67.221)";
    classtype:trojan-activity;
    sid:9000013; rev:1;
)

# 서버 서브넷에서 외부로의 직접 HTTPS (정책 위반)
alert tls 10.10.20.0/24 any -> $EXTERNAL_NET 443 (
    msg:"LOCAL Server Subnet Direct HTTPS (Policy Violation)";
    flow:established,to_server;
    classtype:policy-violation;
    sid:9000001; rev:1;
)

# JA3 핑거프린트 기반 탐지
alert tls $HOME_NET any -> $EXTERNAL_NET 443 (
    msg:"ET TROJAN VineRAT JA3 Fingerprint";
    ja3.hash; content:"72a589da586844d7f0818ce684948eea";
    flow:established,to_server;
    classtype:trojan-activity;
    sid:9000014; rev:1;
)
```

### 4.3 Sigma 규칙 (Sysmon 이벤트 탐지)

```yaml
# 1. HWP PostScript 엔진을 통한 명령 실행 탐지
title: Suspicious HWP GBB Child Process
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
status: experimental
description: HWP의 PostScript 엔진(gbb.exe)에서 cmd.exe 또는 powershell.exe가 생성되는 비정상 행위 탐지
author: KDF IR Team
date: 2024/11/27
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ParentImage|endswith:
            - '\gbb.exe'
        Image|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
            - '\pwsh.exe'
            - '\mshta.exe'
            - '\wscript.exe'
            - '\cscript.exe'
    condition: selection
level: critical
tags:
    - attack.execution
    - attack.t1059.001

---

# 2. VineRAT 지속성 탐지 (레지스트리)
title: VineRAT Registry Persistence
id: b2c3d4e5-f6a7-8901-bcde-f12345678901
status: experimental
description: VineRAT이 사용하는 레지스트리 Run 키 지속성 탐지
author: KDF IR Team
date: 2024/11/27
logsource:
    category: registry_set
    product: windows
detection:
    selection:
        TargetObject|contains: '\CurrentVersion\Run\'
        Details|contains:
            - 'svchost_helper'
            - 'WindowsUpdateHelper'
    condition: selection
level: high
tags:
    - attack.persistence
    - attack.t1547.001

---

# 3. LSASS 메모리 접근 탐지 (Mimikatz)
title: Suspicious LSASS Access from Temp Directory
id: c3d4e5f6-a7b8-9012-cdef-123456789012
status: experimental
description: Temp 디렉토리에서 실행된 프로세스의 LSASS 접근 탐지
author: KDF IR Team
date: 2024/11/27
logsource:
    category: process_access
    product: windows
detection:
    selection:
        TargetImage|endswith: '\lsass.exe'
        SourceImage|contains:
            - '\Temp\'
            - '\AppData\'
        GrantedAccess|contains:
            - '0x1010'
            - '0x1410'
            - '0x1038'
    condition: selection
level: critical
tags:
    - attack.credential_access
    - attack.t1003.001

---

# 4. 비정상 프로세스 체인: 한글 → PostScript → PowerShell
title: HWP Exploitation Chain with Encoded PowerShell
id: d4e5f6a7-b8c9-0123-defa-234567890123
status: experimental
description: HWP 문서에서 인코딩된 PowerShell 실행 체인 탐지
author: KDF IR Team
date: 2024/11/27
logsource:
    category: process_creation
    product: windows
detection:
    selection_ps:
        Image|endswith: '\powershell.exe'
        CommandLine|contains:
            - '-enc'
            - '-encodedcommand'
            - '-e '
    filter_parent:
        ParentImage|endswith:
            - '\cmd.exe'
    grandparent:
        ParentCommandLine|contains: 'gbb.exe'
    condition: selection_ps and filter_parent
level: critical
tags:
    - attack.execution
    - attack.t1059.001
    - attack.t1204.002
```

---

## 5. IOC 활용 가이드

### 5.1 차단 적용

```
방화벽: 45.77.128.93, 103.45.67.221 차단 (Inbound + Outbound)
DNS Sinkhole: darkcloud.live, cloudfront-cdn.xyz, kdf-benefits.com
프록시: 위 도메인 URL 카테고리 차단
메일보안: kdf-benefits.com 발신 차단, HWP 첨부파일 검역 강화
EDR: 파일 해시 블랙리스트 등록
SIEM: Sigma 규칙 적용, 커스텀 상관분석 규칙 등록
IDS/IPS: Suricata 규칙 적용
```

### 5.2 공유 대상

```
TLP:AMBER
- KISA (한국인터넷진흥원): 위협 인텔리전스 공유
- 금융보안원 (FSI): 금융권 위협 정보 공유
- 동종업계 ISAC: 금융 ISAC 공유
- 국정원 사이버안보센터: APT 그룹 추적 협조
```
