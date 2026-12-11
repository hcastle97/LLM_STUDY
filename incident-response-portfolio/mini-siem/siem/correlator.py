"""Rule-based correlation engine."""

import logging
from collections import defaultdict
from datetime import datetime, timedelta

from .models import Alert, NormalizedEvent
from .rules import DetectionRule
from .store import EventStore

logger = logging.getLogger("siem.correlator")


class CorrelationEngine:
    """Evaluates detection rules against stored events to generate alerts."""

    def __init__(self, store: EventStore, rules: list[DetectionRule]):
        self.store = store
        self.rules = [r for r in rules if r.enabled]
        self._fired: set[str] = set()

    def _dedup_key(self, rule_name: str, group_value: str, window_end: str) -> str:
        return f"{rule_name}|{group_value}|{window_end}"

    def evaluate_rule(self, rule: DetectionRule) -> list[Alert]:
        """Evaluate a rule using sliding window over all matching events."""
        events = self.store.conn.execute(
            f"""SELECT * FROM events
                WHERE event_type = ? AND {rule.group_by} IS NOT NULL
                ORDER BY timestamp""",
            (rule.event_type,),
        ).fetchall()

        groups: dict[str, list[dict]] = defaultdict(list)
        for row in events:
            d = dict(row)
            groups[d[rule.group_by]].append(d)

        alerts = []
        window = timedelta(seconds=rule.window_seconds)

        for group_value, group_events in groups.items():
            group_events.sort(key=lambda e: e["timestamp"])
            timestamps = [datetime.fromisoformat(e["timestamp"]) for e in group_events]

            left = 0
            for right in range(len(timestamps)):
                while timestamps[right] - timestamps[left] > window:
                    left += 1

                count = right - left + 1
                if count < rule.threshold:
                    continue

                dedup = self._dedup_key(
                    rule.name, group_value, timestamps[right].strftime("%Y%m%d%H%M")
                )
                if dedup in self._fired:
                    continue
                self._fired.add(dedup)

                matched = group_events[left:right + 1]
                event_ids = [e["event_id"] for e in matched]
                alert = Alert(
                    rule_name=rule.name,
                    severity=rule.severity,
                    description=(
                        f"{rule.description} "
                        f"[{rule.group_by}={group_value}, count={count}, "
                        f"window={rule.window_seconds}s]"
                    ),
                    matched_events=event_ids,
                    timestamp=timestamps[right],
                    metadata={
                        "group_by": rule.group_by,
                        "group_value": group_value,
                        "event_count": count,
                        "window_seconds": rule.window_seconds,
                        "threshold": rule.threshold,
                    },
                )
                alerts.append(alert)
                logger.warning(
                    "ALERT [%s] %s: %s (events=%d)",
                    rule.severity.value.upper(),
                    rule.name,
                    alert.description,
                    len(matched),
                )
                break  # one alert per group per window

        return alerts

    def run_all_rules(self) -> list[Alert]:
        """Evaluate all enabled rules and return generated alerts."""
        all_alerts = []
        for rule in self.rules:
            alerts = self.evaluate_rule(rule)
            all_alerts.extend(alerts)
        return all_alerts

    def ingest_and_correlate(
        self,
        events: list[NormalizedEvent],
        reference_time: datetime | None = None,
    ) -> list[Alert]:
        """Store events, then run correlation rules."""
        self.store.insert_events(events)
        return self.run_all_rules()
