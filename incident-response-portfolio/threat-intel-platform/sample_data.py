"""Load 3CX Supply Chain Attack (2023) IOC data for demonstration.

Based on real-world Lazarus Group (UNC4736) supply chain compromise of 3CXDesktopApp.
IOC sources: CrowdStrike, SentinelOne, Mandiant, Volexity.
"""

from models import add_ioc, init_db

THREAT_GROUP = "Lazarus Group / UNC4736"
CAMPAIGN = "3CX Supply Chain Attack (C0057)"

SAMPLE_IOCS = [
    # --- Malware Hashes (SHA256) ---
    {"type": "sha256",
     "value": "7986bbaee8940da11ce089383521ab420c443ab7b15ed42aed91fd31ce833896",
     "threat_type": "malware", "severity": "critical", "confidence": 99,
     "source": "CrowdStrike",
     "description": "ffmpeg.dll - Trojanized DLL used for side-loading in 3CXDesktopApp (TAXHAUL)",
     "tags": "3cx,lazarus,dll-sideload,T1574.002,supply-chain"},
    {"type": "sha256",
     "value": "11be1803e2e307b647a8a7e02d128335c448ff741bf06bf52b332e0bbf423b03",
     "threat_type": "malware", "severity": "critical", "confidence": 99,
     "source": "SentinelOne",
     "description": "d3dcompiler_47.dll - Payload DLL containing encrypted VEILEDSIGNAL shellcode",
     "tags": "3cx,lazarus,veiledsignal,T1140,supply-chain"},
    {"type": "sha256",
     "value": "aa124a4b4df12b34e74ee7f6c683b2ebec4ce9a8edcf9be345823b4fdcded281",
     "threat_type": "malware", "severity": "critical", "confidence": 98,
     "source": "Mandiant",
     "description": "3CXDesktopApp-18.12.407.msi - Trojanized installer (Windows)",
     "tags": "3cx,lazarus,installer,T1195.002,supply-chain"},
    {"type": "sha256",
     "value": "59e1edf4d82fae4978e97512b0331b7eb21dd4b838b850ba46794d9c7a2c0983",
     "threat_type": "malware", "severity": "critical", "confidence": 98,
     "source": "Mandiant",
     "description": "3CXDesktopApp-18.12.416.msi - Trojanized installer (Windows, updated)",
     "tags": "3cx,lazarus,installer,T1195.002,supply-chain"},

    # --- Malware Hashes (MD5) ---
    {"type": "md5",
     "value": "74bc2d0b6680faa1a5a76b27e5479cbc",
     "threat_type": "malware", "severity": "critical", "confidence": 99,
     "source": "CrowdStrike",
     "description": "ffmpeg.dll MD5 - Trojanized DLL for 3CXDesktopApp side-loading",
     "tags": "3cx,lazarus,dll-sideload,T1574.002,supply-chain"},
    {"type": "md5",
     "value": "82187ad3f0c6c225e2fba0c867280cc9",
     "threat_type": "malware", "severity": "critical", "confidence": 99,
     "source": "SentinelOne",
     "description": "d3dcompiler_47.dll MD5 - Encrypted VEILEDSIGNAL payload carrier",
     "tags": "3cx,lazarus,veiledsignal,T1140,supply-chain"},

    # --- C2 Domains (21) ---
    {"type": "domain", "value": "akamaicontainer.com",
     "threat_type": "c2", "severity": "critical", "confidence": 97,
     "source": "Volexity",
     "description": "Lazarus C2 domain masquerading as Akamai infrastructure",
     "tags": "3cx,lazarus,c2,T1071.001,T1573.002"},
    {"type": "domain", "value": "akamaitechcloudservices.com",
     "threat_type": "c2", "severity": "critical", "confidence": 97,
     "source": "CrowdStrike",
     "description": "Lazarus C2 domain masquerading as Akamai cloud services",
     "tags": "3cx,lazarus,c2,T1071.001,T1573.002"},
    {"type": "domain", "value": "azuredeploystore.com",
     "threat_type": "c2", "severity": "critical", "confidence": 97,
     "source": "SentinelOne",
     "description": "Lazarus C2 domain masquerading as Azure deployment store",
     "tags": "3cx,lazarus,c2,T1071.001,T1573.002"},
    {"type": "domain", "value": "azureonlinecloud.com",
     "threat_type": "c2", "severity": "critical", "confidence": 96,
     "source": "Mandiant",
     "description": "Lazarus C2 domain masquerading as Azure cloud",
     "tags": "3cx,lazarus,c2,T1071.001,T1573.002"},
    {"type": "domain", "value": "azureonlinestorage.com",
     "threat_type": "c2", "severity": "critical", "confidence": 96,
     "source": "Volexity",
     "description": "Lazarus C2 domain masquerading as Azure storage",
     "tags": "3cx,lazarus,c2,T1071.001,T1573.002"},
    {"type": "domain", "value": "dunamistrd.com",
     "threat_type": "c2", "severity": "high", "confidence": 93,
     "source": "CrowdStrike",
     "description": "Lazarus C2 domain used in 3CX campaign",
     "tags": "3cx,lazarus,c2,T1071.001"},
    {"type": "domain", "value": "glcloudservice.com",
     "threat_type": "c2", "severity": "critical", "confidence": 96,
     "source": "SentinelOne",
     "description": "Lazarus C2 domain masquerading as Google Cloud",
     "tags": "3cx,lazarus,c2,T1071.001,T1573.002"},
    {"type": "domain", "value": "journalide.org",
     "threat_type": "c2", "severity": "high", "confidence": 92,
     "source": "Mandiant",
     "description": "Lazarus C2 domain used in 3CX campaign",
     "tags": "3cx,lazarus,c2,T1071.001"},
    {"type": "domain", "value": "msedgepackageinfo.com",
     "threat_type": "c2", "severity": "critical", "confidence": 96,
     "source": "CrowdStrike",
     "description": "Lazarus C2 domain masquerading as Microsoft Edge updates",
     "tags": "3cx,lazarus,c2,T1071.001,T1573.002"},
    {"type": "domain", "value": "msstorageazure.com",
     "threat_type": "c2", "severity": "critical", "confidence": 96,
     "source": "Volexity",
     "description": "Lazarus C2 domain masquerading as MS Azure storage",
     "tags": "3cx,lazarus,c2,T1071.001,T1573.002"},
    {"type": "domain", "value": "msstorageboxes.com",
     "threat_type": "c2", "severity": "critical", "confidence": 95,
     "source": "SentinelOne",
     "description": "Lazarus C2 domain masquerading as MS storage",
     "tags": "3cx,lazarus,c2,T1071.001,T1573.002"},
    {"type": "domain", "value": "officeaddons.com",
     "threat_type": "c2", "severity": "critical", "confidence": 96,
     "source": "Mandiant",
     "description": "Lazarus C2 domain masquerading as Office add-ons",
     "tags": "3cx,lazarus,c2,T1071.001,T1573.002"},
    {"type": "domain", "value": "officestoragebox.com",
     "threat_type": "c2", "severity": "critical", "confidence": 95,
     "source": "CrowdStrike",
     "description": "Lazarus C2 domain masquerading as Office storage",
     "tags": "3cx,lazarus,c2,T1071.001,T1573.002"},
    {"type": "domain", "value": "pbxcloudeservices.com",
     "threat_type": "c2", "severity": "critical", "confidence": 97,
     "source": "SentinelOne",
     "description": "Lazarus C2 domain related to PBX/VoIP services",
     "tags": "3cx,lazarus,c2,T1071.001,T1573.002"},
    {"type": "domain", "value": "pbxphonenetwork.com",
     "threat_type": "c2", "severity": "critical", "confidence": 97,
     "source": "Volexity",
     "description": "Lazarus C2 domain related to PBX phone network",
     "tags": "3cx,lazarus,c2,T1071.001,T1573.002"},
    {"type": "domain", "value": "pbxsources.com",
     "threat_type": "c2", "severity": "critical", "confidence": 96,
     "source": "CrowdStrike",
     "description": "Lazarus C2 domain related to PBX sources",
     "tags": "3cx,lazarus,c2,T1071.001,T1573.002"},
    {"type": "domain", "value": "qwepoi123098.com",
     "threat_type": "c2", "severity": "high", "confidence": 90,
     "source": "Mandiant",
     "description": "Lazarus C2 domain with randomized name pattern",
     "tags": "3cx,lazarus,c2,T1071.001"},
    {"type": "domain", "value": "sbmsa.wiki",
     "threat_type": "c2", "severity": "high", "confidence": 91,
     "source": "SentinelOne",
     "description": "Lazarus C2 domain used in 3CX campaign",
     "tags": "3cx,lazarus,c2,T1071.001"},
    {"type": "domain", "value": "sourceslabs.com",
     "threat_type": "c2", "severity": "high", "confidence": 93,
     "source": "Volexity",
     "description": "Lazarus C2 domain used in 3CX campaign",
     "tags": "3cx,lazarus,c2,T1071.001"},
    {"type": "domain", "value": "visualstudiofactory.com",
     "threat_type": "c2", "severity": "critical", "confidence": 96,
     "source": "CrowdStrike",
     "description": "Lazarus C2 domain masquerading as Visual Studio",
     "tags": "3cx,lazarus,c2,T1071.001,T1573.002"},
    {"type": "domain", "value": "zacharryblogs.com",
     "threat_type": "c2", "severity": "high", "confidence": 92,
     "source": "Mandiant",
     "description": "Lazarus C2 domain used in 3CX campaign",
     "tags": "3cx,lazarus,c2,T1071.001"},

    # --- Staging URL (GitHub ICO) ---
    {"type": "url",
     "value": "https://raw.githubusercontent.com/IconStorages/images/main/icon0.ico",
     "threat_type": "malware", "severity": "high", "confidence": 95,
     "source": "SentinelOne",
     "description": "GitHub-hosted ICO file containing encoded C2 URLs (icon0.ico through icon15.ico)",
     "tags": "3cx,lazarus,staging,github,T1102,T1027"},
]

MITRE_TECHNIQUES = [
    "T1195.002",  # Supply Chain Compromise: Compromise Software Supply Chain
    "T1574.002",  # Hijack Execution Flow: DLL Side-Loading
    "T1140",      # Deobfuscate/Decode Files or Information
    "T1573.002",  # Encrypted Channel: Asymmetric Cryptography
    "T1071.001",  # Application Layer Protocol: Web Protocols
    "T1497.003",  # Virtualization/Sandbox Evasion: Time Based Evasion
    "T1027",      # Obfuscated Files or Information
    "T1553.002",  # Subvert Trust Controls: Code Signing
    "T1005",      # Data from Local System
    "T1041",      # Exfiltration Over C2 Channel
]


def load_sample_data(db_path=None):
    init_db(db_path)
    loaded = 0
    for ioc in SAMPLE_IOCS:
        try:
            kwargs = dict(ioc)
            kwargs["ioc_type"] = kwargs.pop("type")
            if db_path:
                kwargs["db_path"] = db_path
            add_ioc(**kwargs)
            loaded += 1
        except Exception:
            pass
    return loaded


if __name__ == "__main__":
    count = load_sample_data()
    print(f"Loaded {count} 3CX Supply Chain Attack IOCs into the database.")
