"""Statistical analysis for log entries."""

from collections import Counter, defaultdict
from typing import Dict, List

from .models import LogEntry


class StatisticsAnalyzer:
    def analyze(self, entries: List[LogEntry]) -> dict:
        return {
            "total_entries": len(entries),
            "entries_by_type": self._count_by_type(entries),
            "entries_by_severity": self._count_by_severity(entries),
            "top_source_ips": self._top_source_ips(entries),
            "hourly_distribution": self._hourly_distribution(entries),
            "http_status_distribution": self._http_status_distribution(entries),
            "error_rate": self._error_rate(entries),
        }

    @staticmethod
    def _count_by_type(entries: List[LogEntry]) -> Dict[str, int]:
        return dict(Counter(e.log_type for e in entries))

    @staticmethod
    def _count_by_severity(entries: List[LogEntry]) -> Dict[str, int]:
        return dict(Counter(e.severity for e in entries))

    @staticmethod
    def _top_source_ips(entries: List[LogEntry], limit: int = 20) -> List[dict]:
        counter = Counter(e.source_ip for e in entries if e.source_ip)
        return [{"ip": ip, "count": c} for ip, c in counter.most_common(limit)]

    @staticmethod
    def _hourly_distribution(entries: List[LogEntry]) -> Dict[str, int]:
        dist: Dict[str, int] = defaultdict(int)
        for e in entries:
            if e.timestamp:
                hour = f"{e.timestamp.hour:02d}:00"
                dist[hour] += 1
        return dict(sorted(dist.items()))

    @staticmethod
    def _http_status_distribution(entries: List[LogEntry]) -> Dict[str, int]:
        counter: Dict[str, int] = defaultdict(int)
        for e in entries:
            if e.log_type in ("apache", "nginx") and "status" in e.extra:
                group = f"{e.extra['status'] // 100}xx"
                counter[group] += 1
        return dict(sorted(counter.items()))

    @staticmethod
    def _error_rate(entries: List[LogEntry]) -> dict:
        web_entries = [e for e in entries if e.log_type in ("apache", "nginx")]
        if not web_entries:
            return {"total_requests": 0, "error_count": 0, "error_rate_percent": 0.0}
        errors = sum(1 for e in web_entries if e.extra.get("status", 0) >= 400)
        rate = (errors / len(web_entries)) * 100
        return {
            "total_requests": len(web_entries),
            "error_count": errors,
            "error_rate_percent": round(rate, 2),
        }
