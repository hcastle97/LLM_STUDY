"""Command-line interface for mini-SIEM."""

import argparse
import json
import logging
import sys
from pathlib import Path

from .alerter import Alerter
from .collector import collect_from_file
from .correlator import CorrelationEngine
from .rules import load_rules_from_directory, load_rules_from_file
from .store import EventStore


def setup_logging(verbose: bool = False):
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def cmd_ingest(args):
    """Ingest log files into the event store."""
    store = EventStore(args.db)
    count = 0
    for filepath in args.files:
        path = Path(filepath)
        if not path.exists():
            logging.error("File not found: %s", path)
            continue
        events = list(collect_from_file(path, args.format))
        store.insert_events(events)
        count += len(events)
        logging.info("Ingested %d events from %s", len(events), path)

    logging.info("Total events ingested: %d (store total: %d)", count, store.get_event_count())
    store.close()


def cmd_correlate(args):
    """Run correlation rules against stored events."""
    store = EventStore(args.db)
    rules_path = Path(args.rules)

    if rules_path.is_dir():
        rules = load_rules_from_directory(rules_path)
    else:
        rules = load_rules_from_file(rules_path)

    logging.info("Loaded %d rules (%d enabled)", len(rules), sum(1 for r in rules if r.enabled))

    engine = CorrelationEngine(store, rules)
    alerter = Alerter(store, alert_log_path=Path(args.alert_log) if args.alert_log else None)

    all_alerts = engine.run_all_rules()
    alerter.process_alerts(all_alerts)

    logging.info("Correlation complete: %d alerts generated", len(all_alerts))
    if all_alerts:
        summary = alerter.get_summary()
        logging.info("Alert summary: %s", json.dumps(summary, indent=2))

    store.close()


def cmd_query(args):
    """Query events or alerts from the store."""
    store = EventStore(args.db)

    if args.target == "events":
        results = store.query_events(
            event_type=args.type,
            source_ip=args.source_ip,
            username=args.username,
            limit=args.limit,
        )
    else:
        results = store.query_alerts(
            severity=args.severity,
            rule_name=args.rule,
            limit=args.limit,
        )

    for item in results:
        print(json.dumps(item, indent=2))

    logging.info("Found %d %s", len(results), args.target)
    store.close()


def cmd_run(args):
    """Full pipeline: ingest, correlate, alert."""
    store = EventStore(args.db)
    rules_path = Path(args.rules)

    if rules_path.is_dir():
        rules = load_rules_from_directory(rules_path)
    else:
        rules = load_rules_from_file(rules_path)

    logging.info("Loaded %d rules", len(rules))

    total_events = 0
    for filepath in args.files:
        path = Path(filepath)
        if not path.exists():
            logging.error("File not found: %s", path)
            continue
        events = list(collect_from_file(path))
        store.insert_events(events)
        total_events += len(events)
        logging.info("Ingested %d events from %s", len(events), path)

    logging.info("Total events: %d", total_events)

    engine = CorrelationEngine(store, rules)
    alerter = Alerter(store, alert_log_path=Path(args.alert_log) if args.alert_log else None)

    alerts = engine.run_all_rules()
    alerter.process_alerts(alerts)

    print(f"\n{'='*60}")
    print(f"  Mini-SIEM Run Summary")
    print(f"{'='*60}")
    print(f"  Events ingested:  {total_events}")
    print(f"  Rules evaluated:  {len(rules)}")
    print(f"  Alerts generated: {len(alerts)}")
    if alerts:
        print(f"\n  Alerts by severity:")
        summary = alerter.get_summary()
        for sev, cnt in sorted(summary["by_severity"].items()):
            print(f"    {sev.upper():10s}: {cnt}")
        print(f"\n  Alerts by rule:")
        for rule, cnt in sorted(summary["by_rule"].items()):
            print(f"    {rule}: {cnt}")
    print(f"{'='*60}\n")

    store.close()


def main():
    parser = argparse.ArgumentParser(
        description="Mini-SIEM: Security Information and Event Management"
    )
    parser.add_argument("--db", default="siem.db", help="SQLite database path")
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    # ingest
    p_ingest = sub.add_parser("ingest", help="Ingest log files")
    p_ingest.add_argument("files", nargs="+", help="Log file paths")
    p_ingest.add_argument("--format", choices=["syslog", "csv"], default=None)
    p_ingest.set_defaults(func=cmd_ingest)

    # correlate
    p_corr = sub.add_parser("correlate", help="Run correlation rules")
    p_corr.add_argument("--rules", required=True, help="Rules file or directory")
    p_corr.add_argument("--alert-log", default=None, help="Alert log file (JSONL)")
    p_corr.set_defaults(func=cmd_correlate)

    # query
    p_query = sub.add_parser("query", help="Query events or alerts")
    p_query.add_argument("target", choices=["events", "alerts"])
    p_query.add_argument("--type", default=None, help="Event type filter")
    p_query.add_argument("--source-ip", default=None)
    p_query.add_argument("--username", default=None)
    p_query.add_argument("--severity", default=None)
    p_query.add_argument("--rule", default=None)
    p_query.add_argument("--limit", type=int, default=50)
    p_query.set_defaults(func=cmd_query)

    # run (full pipeline)
    p_run = sub.add_parser("run", help="Ingest + correlate + alert")
    p_run.add_argument("files", nargs="+", help="Log file paths")
    p_run.add_argument("--rules", required=True, help="Rules file or directory")
    p_run.add_argument("--alert-log", default=None, help="Alert log file (JSONL)")
    p_run.set_defaults(func=cmd_run)

    args = parser.parse_args()
    setup_logging(args.verbose)
    args.func(args)


if __name__ == "__main__":
    main()
