"""Load sample IOC data for demonstration."""

from models import add_ioc, init_db

SAMPLE_IOCS = [
    # Malware C2 IPs
    {"type": "ip", "value": "185.220.101.42", "threat_type": "c2",
     "severity": "critical", "confidence": 95, "source": "abuse.ch",
     "description": "Emotet C2 server", "tags": "emotet,trojan,banking"},
    {"type": "ip", "value": "91.219.236.222", "threat_type": "malware",
     "severity": "high", "confidence": 88, "source": "virustotal",
     "description": "Cobalt Strike beacon server", "tags": "cobaltstrike,apt"},
    {"type": "ip", "value": "45.33.32.156", "threat_type": "scanner",
     "severity": "low", "confidence": 60, "source": "honeypot",
     "description": "Known port scanner", "tags": "scanner,recon"},
    {"type": "ip", "value": "198.51.100.23", "threat_type": "malware",
     "severity": "high", "confidence": 82, "source": "mandiant",
     "description": "APT29 infrastructure", "tags": "apt29,cozyBear"},
    {"type": "ip", "value": "203.0.113.50", "threat_type": "botnet",
     "severity": "medium", "confidence": 70, "source": "shadowserver",
     "description": "Mirai botnet node", "tags": "mirai,iot,botnet"},

    # Malicious domains
    {"type": "domain", "value": "evil-login.example.com", "threat_type": "phishing",
     "severity": "high", "confidence": 92, "source": "phishtank",
     "description": "Credential harvesting site mimicking bank login", "tags": "phishing,banking,credential"},
    {"type": "domain", "value": "update-service.example.net", "threat_type": "c2",
     "severity": "critical", "confidence": 97, "source": "abuse.ch",
     "description": "TrickBot C2 domain", "tags": "trickbot,c2,banking"},
    {"type": "domain", "value": "free-download.example.org", "threat_type": "malware",
     "severity": "medium", "confidence": 75, "source": "urlhaus",
     "description": "Malware distribution site", "tags": "malware,distribution"},
    {"type": "domain", "value": "cdn-static.example.info", "threat_type": "apt",
     "severity": "critical", "confidence": 90, "source": "mandiant",
     "description": "APT41 staging domain", "tags": "apt41,china,staging"},

    # Malware hashes (MD5)
    {"type": "md5", "value": "d41d8cd98f00b204e9800998ecf8427e", "threat_type": "malware",
     "severity": "high", "confidence": 85, "source": "virustotal",
     "description": "Emotet dropper sample", "tags": "emotet,dropper"},
    {"type": "md5", "value": "098f6bcd4621d373cade4e832627b4f6", "threat_type": "ransomware",
     "severity": "critical", "confidence": 98, "source": "hybrid-analysis",
     "description": "LockBit 3.0 ransomware binary", "tags": "lockbit,ransomware"},

    # Malware hashes (SHA256)
    {"type": "sha256", "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
     "threat_type": "malware", "severity": "high", "confidence": 91, "source": "malwarebazaar",
     "description": "QakBot loader", "tags": "qakbot,loader,banking"},
    {"type": "sha256", "value": "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e",
     "threat_type": "apt", "severity": "critical", "confidence": 94, "source": "mandiant",
     "description": "SolarWinds SUNBURST backdoor", "tags": "sunburst,apt29,supply-chain"},

    # Malicious URLs
    {"type": "url", "value": "https://evil-login.example.com/wp-admin/login.php",
     "threat_type": "phishing", "severity": "high", "confidence": 93, "source": "phishtank",
     "description": "WordPress admin phishing page", "tags": "phishing,wordpress"},
    {"type": "url", "value": "http://free-download.example.org/update.exe",
     "threat_type": "malware", "severity": "critical", "confidence": 96, "source": "urlhaus",
     "description": "Malware payload download URL", "tags": "malware,payload,exe"},

    # Malicious emails
    {"type": "email", "value": "admin@evil-login.example.com", "threat_type": "phishing",
     "severity": "medium", "confidence": 80, "source": "spamhaus",
     "description": "Phishing campaign sender", "tags": "phishing,spam"},
    {"type": "email", "value": "support@update-service.example.net", "threat_type": "spam",
     "severity": "low", "confidence": 65, "source": "spamhaus",
     "description": "Spam campaign sender address", "tags": "spam,bulk"},

    # Additional threat intelligence
    {"type": "ip", "value": "10.0.0.1", "threat_type": "unknown",
     "severity": "low", "confidence": 30, "source": "internal",
     "description": "Internal scan detected - possible lateral movement", "tags": "internal,lateral"},
    {"type": "domain", "value": "data-exfil.example.biz", "threat_type": "apt",
     "severity": "critical", "confidence": 88, "source": "crowdstrike",
     "description": "Data exfiltration endpoint used by FancyBear", "tags": "apt28,fancybear,exfil"},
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
    print(f"Loaded {count} sample IOCs into the database.")
