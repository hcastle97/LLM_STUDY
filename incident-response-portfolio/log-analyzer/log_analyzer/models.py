"""Data models for parsed log entries."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class LogEntry:
    timestamp: Optional[datetime]
    source_ip: Optional[str]
    message: str
    raw: str
    log_type: str
    severity: str = "info"
    extra: dict = field(default_factory=dict)
