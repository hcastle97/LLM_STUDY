"""CLI entry point for the log analyzer."""

import argparse
import sys
from pathlib import Path
from typing import List

from .models import LogEntry
from .parsers import (
    ApacheParser,
    AuthLogParser,
    IptablesParser,
    NginxParser,
    SyslogParser,
    SysmonParser,
    ProxyParser,
)
from .detector import AnomalyDetector
from .stats import StatisticsAnalyzer
from .reporter import Reporter

PARSERS = {
    "syslog": SyslogParser,
    "apache": ApacheParser,
    "nginx": NginxParser,
    "iptables": IptablesParser,
    "auth": AuthLogParser,
    "sysmon": SysmonParser,
    "proxy": ProxyParser,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-analyzer",
        description="Security log analysis tool — parses logs, detects anomalies, and generates reports.",
    )
    parser.add_argument(
        "files", nargs="+", type=str,
        help="Log file(s) to analyze",
    )
    parser.add_argument(
        "-t", "--type", choices=list(PARSERS.keys()), default=None,
        help="Log type (auto-detected if omitted)",
    )
    parser.add_argument(
        "-f", "--format", choices=["json", "text"], default="text",
        dest="output_format",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "-o", "--output", type=str, default=None,
        help="Output file path (default: stdout)",
    )
    parser.add_argument(
        "--brute-force-threshold", type=int, default=5,
        help="Failed login attempts to trigger brute force alert (default: 5)",
    )
    parser.add_argument(
        "--port-scan-threshold", type=int, default=10,
        help="Distinct ports to trigger port scan alert (default: 10)",
    )
    parser.add_argument(
        "--ddos-threshold", type=int, default=100,
        help="Requests per window to trigger DDoS alert (default: 100)",
    )
    parser.add_argument(
        "--ddos-window", type=int, default=60,
        help="DDoS detection window in seconds (default: 60)",
    )
    return parser


def detect_log_type(filepath: str) -> str:
    name = Path(filepath).name.lower()
    if "sysmon" in name:
        return "sysmon"
    if "proxy" in name or "squid" in name:
        return "proxy"
    if "auth" in name:
        return "auth"
    if "iptables" in name or "firewall" in name:
        return "iptables"
    if "nginx" in name:
        return "nginx"
    if "apache" in name or "access" in name:
        return "apache"
    return "syslog"


def load_and_parse(filepaths: List[str], log_type: str = None) -> List[LogEntry]:
    all_entries = []
    for fp in filepaths:
        path = Path(fp)
        if not path.exists():
            print(f"Warning: file not found: {fp}", file=sys.stderr)
            continue
        effective_type = log_type or detect_log_type(fp)
        parser_cls = PARSERS.get(effective_type)
        if not parser_cls:
            print(f"Warning: unknown log type '{effective_type}' for {fp}", file=sys.stderr)
            continue
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        parser = parser_cls()
        entries = parser.parse(lines)
        all_entries.extend(entries)
    return all_entries


def main(argv: List[str] = None) -> int:
    args = build_parser().parse_args(argv)

    entries = load_and_parse(args.files, args.type)
    if not entries:
        print("No log entries parsed.", file=sys.stderr)
        return 1

    detector = AnomalyDetector(
        brute_force_threshold=args.brute_force_threshold,
        port_scan_threshold=args.port_scan_threshold,
        ddos_threshold=args.ddos_threshold,
        ddos_window_seconds=args.ddos_window,
    )
    alerts = detector.detect(entries)

    analyzer = StatisticsAnalyzer()
    stats = analyzer.analyze(entries)

    reporter = Reporter()
    report = reporter.generate(stats, alerts, fmt=args.output_format)

    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(report)

    return 0


if __name__ == "__main__":
    sys.exit(main())
