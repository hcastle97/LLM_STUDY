"""Report generation in JSON and text formats."""

import json
from datetime import datetime
from typing import List

from .detector import Alert


class Reporter:
    def generate(self, stats: dict, alerts: List[Alert], fmt: str = "json") -> str:
        report_data = {
            "report_generated": datetime.now().isoformat(),
            "statistics": stats,
            "alerts": [a.to_dict() for a in alerts],
            "summary": {
                "total_alerts": len(alerts),
                "critical": sum(1 for a in alerts if a.severity == "critical"),
                "high": sum(1 for a in alerts if a.severity == "high"),
                "medium": sum(1 for a in alerts if a.severity == "medium"),
                "low": sum(1 for a in alerts if a.severity == "low"),
            },
        }
        if fmt == "json":
            return json.dumps(report_data, indent=2, ensure_ascii=False, default=str)
        return self._format_text(report_data)

    @staticmethod
    def _format_text(data: dict) -> str:
        lines = []
        lines.append("=" * 60)
        lines.append("       SECURITY LOG ANALYSIS REPORT")
        lines.append("=" * 60)
        lines.append(f"Generated: {data['report_generated']}")
        lines.append("")

        summary = data["summary"]
        lines.append("--- ALERT SUMMARY ---")
        lines.append(f"  Total Alerts:  {summary['total_alerts']}")
        lines.append(f"  Critical:      {summary['critical']}")
        lines.append(f"  High:          {summary['high']}")
        lines.append(f"  Medium:        {summary['medium']}")
        lines.append(f"  Low:           {summary['low']}")
        lines.append("")

        stats = data["statistics"]
        lines.append("--- STATISTICS ---")
        lines.append(f"  Total Log Entries: {stats['total_entries']}")
        lines.append("")

        if stats.get("entries_by_type"):
            lines.append("  Entries by Type:")
            for t, c in stats["entries_by_type"].items():
                lines.append(f"    {t:15s} {c}")
            lines.append("")

        if stats.get("entries_by_severity"):
            lines.append("  Entries by Severity:")
            for s, c in stats["entries_by_severity"].items():
                lines.append(f"    {s:15s} {c}")
            lines.append("")

        if stats.get("top_source_ips"):
            lines.append("  Top Source IPs:")
            for item in stats["top_source_ips"][:10]:
                lines.append(f"    {item['ip']:20s} {item['count']} hits")
            lines.append("")

        if stats.get("hourly_distribution"):
            lines.append("  Hourly Distribution:")
            for hour, count in stats["hourly_distribution"].items():
                bar = "#" * min(count, 50)
                lines.append(f"    {hour}  {bar} ({count})")
            lines.append("")

        err = stats.get("error_rate", {})
        if err.get("total_requests"):
            lines.append(f"  HTTP Error Rate: {err['error_rate_percent']}% "
                         f"({err['error_count']}/{err['total_requests']})")
            lines.append("")

        if data["alerts"]:
            lines.append("--- ALERTS ---")
            for i, alert in enumerate(data["alerts"], 1):
                lines.append(f"  [{i}] [{alert['severity'].upper()}] {alert['alert_type']}")
                lines.append(f"      Source: {alert['source_ip']}")
                lines.append(f"      {alert['description']}")
                lines.append(f"      Evidence count: {alert['evidence_count']}")
                lines.append("")

        lines.append("=" * 60)
        return "\n".join(lines)
