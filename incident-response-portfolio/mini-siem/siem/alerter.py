"""Alert notification and logging system."""

import json
import logging
from datetime import datetime
from pathlib import Path

from .models import Alert
from .store import EventStore

logger = logging.getLogger("siem.alerter")

SEVERITY_COLORS = {
    "critical": "\033[91m",  # red
    "high": "\033[93m",      # yellow
    "medium": "\033[96m",    # cyan
    "low": "\033[92m",       # green
}
RESET = "\033[0m"


class Alerter:
    """Handles alert output: console, file logging, and database persistence."""

    def __init__(self, store: EventStore, alert_log_path: Path | None = None):
        self.store = store
        self.alert_log_path = alert_log_path

    def process_alert(self, alert: Alert):
        """Store and display an alert."""
        self.store.insert_alert(alert)
        self._log_alert(alert)
        if self.alert_log_path:
            self._write_alert_to_file(alert)

    def process_alerts(self, alerts: list[Alert]):
        for alert in alerts:
            self.process_alert(alert)

    def _log_alert(self, alert: Alert):
        color = SEVERITY_COLORS.get(alert.severity.value, "")
        logger.info(
            "%s[ALERT] [%s] %s%s\n  Rule: %s\n  Events: %d\n  Time: %s",
            color,
            alert.severity.value.upper(),
            alert.description,
            RESET,
            alert.rule_name,
            len(alert.matched_events),
            alert.timestamp.isoformat(),
        )

    def _write_alert_to_file(self, alert: Alert):
        with open(self.alert_log_path, "a") as f:
            f.write(json.dumps(alert.to_dict()) + "\n")

    def get_summary(self) -> dict:
        """Get a summary of all alerts in the store."""
        alerts = self.store.query_alerts(limit=10000)
        summary = {
            "total_alerts": len(alerts),
            "by_severity": {},
            "by_rule": {},
        }
        for a in alerts:
            sev = a["severity"]
            summary["by_severity"][sev] = summary["by_severity"].get(sev, 0) + 1
            rule = a["rule_name"]
            summary["by_rule"][rule] = summary["by_rule"].get(rule, 0) + 1
        return summary
