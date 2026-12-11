"""YAML-based detection rule loader and manager."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml

from .models import Severity


@dataclass
class DetectionRule:
    """A correlation/detection rule loaded from YAML."""
    name: str
    description: str
    severity: Severity
    event_type: str
    group_by: str                # field to group events by (e.g. "source_ip")
    threshold: int               # minimum event count to trigger
    window_seconds: int          # time window in seconds
    enabled: bool = True
    tags: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "severity": self.severity.value,
            "event_type": self.event_type,
            "group_by": self.group_by,
            "threshold": self.threshold,
            "window_seconds": self.window_seconds,
            "enabled": self.enabled,
            "tags": self.tags,
        }


def load_rule(rule_data: dict) -> DetectionRule:
    """Parse a single rule definition dict into a DetectionRule."""
    detection = rule_data.get("detection", {})
    return DetectionRule(
        name=rule_data["title"],
        description=rule_data.get("description", ""),
        severity=Severity(rule_data.get("level", "medium")),
        event_type=detection.get("event_type", "unknown"),
        group_by=detection.get("group_by", "source_ip"),
        threshold=detection.get("threshold", 5),
        window_seconds=detection.get("window_seconds", 300),
        enabled=rule_data.get("enabled", True),
        tags=rule_data.get("tags", []),
        metadata=rule_data.get("metadata", {}),
    )


def load_rules_from_file(filepath: Path) -> list[DetectionRule]:
    """Load one or more rules from a YAML file."""
    with open(filepath) as f:
        content = yaml.safe_load(f)

    if content is None:
        return []

    if isinstance(content, list):
        return [load_rule(r) for r in content]

    return [load_rule(content)]


def load_rules_from_directory(directory: Path) -> list[DetectionRule]:
    """Load all YAML rules from a directory."""
    rules = []
    dir_path = Path(directory)
    for path in sorted(dir_path.glob("*.yml")):
        rules.extend(load_rules_from_file(path))
    for path in sorted(dir_path.glob("*.yaml")):
        rules.extend(load_rules_from_file(path))
    return rules
