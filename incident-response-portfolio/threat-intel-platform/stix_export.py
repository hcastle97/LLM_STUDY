"""Export IOCs to STIX 2.1 JSON format with ThreatActor support."""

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

LAZARUS_THREAT_ACTOR = {
    "type": "threat-actor",
    "spec_version": "2.1",
    "id": "threat-actor--0c5b049f-9742-4a5e-9bae-c48a1c452c3e",
    "created": "2023-03-29T00:00:00.000Z",
    "modified": "2023-04-20T00:00:00.000Z",
    "name": "Lazarus Group",
    "description": "North Korean state-sponsored threat group also tracked as UNC4736, LABYRINTH CHOLLIMA, and ZINC. Responsible for the 2023 3CX supply chain attack (MITRE C0057) which compromised the 3CXDesktopApp build pipeline through a prior Trading Technologies X_TRADER compromise. The group targets financial institutions, cryptocurrency exchanges, and technology companies for both espionage and financial gain.",
    "threat_actor_types": ["nation-state"],
    "aliases": ["UNC4736", "LABYRINTH CHOLLIMA", "ZINC", "Hidden Cobra", "APT38"],
    "roles": ["agent", "infrastructure-operator"],
    "goals": ["financial-gain", "intelligence-collection"],
    "sophistication": "expert",
    "resource_level": "government",
    "primary_motivation": "organizational-gain",
    "secondary_motivations": ["ideology", "personal-gain"],
    "labels": ["nation-state", "north-korea", "lazarus", "supply-chain"],
    "external_references": [
        {"source_name": "MITRE ATT&CK", "external_id": "G0032",
         "url": "https://attack.mitre.org/groups/G0032/"},
        {"source_name": "MITRE ATT&CK Campaign", "external_id": "C0057",
         "description": "3CX Supply Chain Compromise"},
        {"source_name": "CrowdStrike",
         "description": "LABYRINTH CHOLLIMA / 3CX Supply Chain Attack"},
        {"source_name": "Mandiant",
         "description": "UNC4736 - 3CX Supply Chain Compromise"},
    ],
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


def _build_relationships(indicators: list[dict], threat_actor: dict) -> list[dict]:
    relationships = []
    for ind in indicators:
        relationships.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": _make_id("relationship"),
            "created": datetime.now(timezone.utc).isoformat(),
            "modified": datetime.now(timezone.utc).isoformat(),
            "relationship_type": "indicates",
            "source_ref": ind["id"],
            "target_ref": threat_actor["id"],
        })
    return relationships


def export_to_stix_bundle(iocs: list[dict], include_threat_actor: bool = True) -> dict:
    indicators = [ioc_to_stix_indicator(ioc) for ioc in iocs]
    objects = list(indicators)

    if include_threat_actor and indicators:
        objects.append(LAZARUS_THREAT_ACTOR)
        objects.extend(_build_relationships(indicators, LAZARUS_THREAT_ACTOR))

    return {
        "type": "bundle",
        "id": _make_id("bundle"),
        "objects": objects,
    }


def export_to_stix_json(iocs: list[dict], indent: int = 2,
                        include_threat_actor: bool = True) -> str:
    bundle = export_to_stix_bundle(iocs, include_threat_actor=include_threat_actor)
    return json.dumps(bundle, indent=indent, ensure_ascii=False)
