"""Anomaly detection engine for security log analysis."""

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Dict, List

from .models import LogEntry


@dataclass
class Alert:
    alert_type: str
    severity: str
    source_ip: str
    description: str
    evidence_count: int
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "alert_type": self.alert_type,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "description": self.description,
            "evidence_count": self.evidence_count,
            "details": self.details,
        }


class AnomalyDetector:
    def __init__(
        self,
        brute_force_threshold: int = 5,
        port_scan_threshold: int = 10,
        ddos_threshold: int = 100,
        ddos_window_seconds: int = 60,
    ):
        self.brute_force_threshold = brute_force_threshold
        self.port_scan_threshold = port_scan_threshold
        self.ddos_threshold = ddos_threshold
        self.ddos_window = timedelta(seconds=ddos_window_seconds)

    def detect(self, entries: List[LogEntry]) -> List[Alert]:
        alerts = []
        alerts.extend(self._detect_brute_force(entries))
        alerts.extend(self._detect_port_scan(entries))
        alerts.extend(self._detect_ddos(entries))
        alerts.extend(self._detect_unauthorized_access(entries))
        return alerts

    def _detect_brute_force(self, entries: List[LogEntry]) -> List[Alert]:
        failed_by_ip: Dict[str, int] = defaultdict(int)
        for e in entries:
            if e.log_type == "auth" and e.extra.get("auth_type") == "failed":
                if e.source_ip:
                    failed_by_ip[e.source_ip] += 1

        alerts = []
        for ip, count in failed_by_ip.items():
            if count >= self.brute_force_threshold:
                alerts.append(Alert(
                    alert_type="brute_force",
                    severity="high",
                    source_ip=ip,
                    description=f"Brute force attack detected: {count} failed login attempts from {ip}",
                    evidence_count=count,
                    details={"failed_attempts": count, "threshold": self.brute_force_threshold},
                ))
        return alerts

    def _detect_port_scan(self, entries: List[LogEntry]) -> List[Alert]:
        ports_by_ip: Dict[str, set] = defaultdict(set)
        for e in entries:
            if e.log_type == "iptables" and e.extra.get("dpt"):
                if e.source_ip:
                    ports_by_ip[e.source_ip].add(e.extra["dpt"])

        alerts = []
        for ip, ports in ports_by_ip.items():
            if len(ports) >= self.port_scan_threshold:
                alerts.append(Alert(
                    alert_type="port_scan",
                    severity="medium",
                    source_ip=ip,
                    description=f"Port scan detected: {len(ports)} distinct ports probed from {ip}",
                    evidence_count=len(ports),
                    details={
                        "ports_scanned": sorted(ports),
                        "threshold": self.port_scan_threshold,
                    },
                ))
        return alerts

    def _detect_ddos(self, entries: List[LogEntry]) -> List[Alert]:
        web_entries = [
            e for e in entries
            if e.log_type in ("apache", "nginx") and e.source_ip and e.timestamp
        ]
        web_entries.sort(key=lambda e: e.timestamp)

        ip_windows: Dict[str, list] = defaultdict(list)
        alerts = []
        seen = set()

        for e in web_entries:
            ip_windows[e.source_ip].append(e.timestamp)
            timestamps = ip_windows[e.source_ip]
            while timestamps and (e.timestamp - timestamps[0]) > self.ddos_window:
                timestamps.pop(0)
            if len(timestamps) >= self.ddos_threshold and e.source_ip not in seen:
                seen.add(e.source_ip)
                alerts.append(Alert(
                    alert_type="ddos_suspect",
                    severity="critical",
                    source_ip=e.source_ip,
                    description=f"DDoS suspected: {len(timestamps)} requests in {self.ddos_window.seconds}s from {e.source_ip}",
                    evidence_count=len(timestamps),
                    details={
                        "requests_in_window": len(timestamps),
                        "window_seconds": self.ddos_window.seconds,
                        "threshold": self.ddos_threshold,
                    },
                ))
        return alerts

    def _detect_unauthorized_access(self, entries: List[LogEntry]) -> List[Alert]:
        suspicious_paths = {
            "/admin", "/wp-admin", "/phpmyadmin", "/manager",
            "/.env", "/etc/passwd", "/etc/shadow",
            "/wp-login.php", "/xmlrpc.php", "/shell",
            "/../", "/cmd", "/eval",
        }
        hits_by_ip: Dict[str, List[str]] = defaultdict(list)

        for e in entries:
            if e.log_type in ("apache", "nginx"):
                path = e.extra.get("path", "").lower()
                for sp in suspicious_paths:
                    if sp in path:
                        if e.source_ip:
                            hits_by_ip[e.source_ip].append(e.extra.get("path", ""))
                        break

        alerts = []
        for ip, paths in hits_by_ip.items():
            alerts.append(Alert(
                alert_type="unauthorized_access",
                severity="high",
                source_ip=ip,
                description=f"Unauthorized access attempts: {len(paths)} suspicious path requests from {ip}",
                evidence_count=len(paths),
                details={"suspicious_paths": list(set(paths))},
            ))
        return alerts
