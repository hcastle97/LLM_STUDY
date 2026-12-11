"""Export IOCs to STIX 2.1 JSON format."""

import json
import uuid
from datetime import datetime, timezone


STIX_IOC_TYPE_MAP = {
    "ip": ("ipv4-addr", "value"),
    "domain": ("domain-name", "value"),
    "url": ("url", "value"),
    "email": ("email-addr", "value"),
    "md5": ("file", "hashes.MD5"),
    "sha256": ("file", "hashes.SHA-256"),
}

THREAT_TYPE_TO_LABEL = {
    "malware": "malicious-activity",
    "phishing": "anomalous-activity",
    "c2": "malicious-activity",
    "ransomware": "malicious-activity",
    "botnet": "malicious-activity",
    "apt": "malicious-activity",
    "spam": "anomalous-activity",
    "scanner": "benign",
    "unknown": "unknown",
}


def _make_id(prefix: str) -> str:
    return f"{prefix}--{uuid.uuid4()}"


def ioc_to_stix_indicator(ioc: dict) -> dict:
    sco_type, prop = STIX_IOC_TYPE_MAP.get(ioc["type"], ("artifact", "payload_bin"))

    if ioc["type"] in ("md5", "sha256"):
        hash_key = "MD5" if ioc["type"] == "md5" else "SHA-256"
        pattern = f"[file:hashes.'{hash_key}' = '{ioc['value']}']"
    else:
        pattern = f"[{sco_type}:{prop} = '{ioc['value']}']"

    label = THREAT_TYPE_TO_LABEL.get(ioc.get("threat_type", "unknown"), "unknown")
    confidence = ioc.get("confidence", 50)

    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": _make_id("indicator"),
        "created": ioc.get("created_at", datetime.now(timezone.utc).isoformat()),
        "modified": ioc.get("updated_at", datetime.now(timezone.utc).isoformat()),
        "name": f"{ioc['type'].upper()} IOC: {ioc['value']}",
        "description": ioc.get("description", ""),
        "indicator_types": [label],
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": ioc.get("first_seen", datetime.now(timezone.utc).isoformat()),
        "confidence": confidence,
        "labels": [ioc.get("threat_type", "unknown"), ioc.get("severity", "medium")],
        "external_references": [
            {"source_name": ioc.get("source", "manual")}
        ],
    }


def export_to_stix_bundle(iocs: list[dict]) -> dict:
    objects = [ioc_to_stix_indicator(ioc) for ioc in iocs]
    return {
        "type": "bundle",
        "id": _make_id("bundle"),
        "objects": objects,
    }


def export_to_stix_json(iocs: list[dict], indent: int = 2) -> str:
    bundle = export_to_stix_bundle(iocs)
    return json.dumps(bundle, indent=indent, ensure_ascii=False)
