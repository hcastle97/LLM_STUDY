#!/usr/bin/env python3
"""CLI tool for the Threat Intelligence Platform."""

import argparse
import json
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))

from models import init_db, add_ioc, search_iocs, get_ioc_by_id, update_ioc, delete_ioc, get_statistics
from stix_export import export_to_stix_json
from sample_data import load_sample_data


def cmd_init(args):
    init_db()
    print("[+] Database initialized.")
    if args.sample:
        count = load_sample_data()
        print(f"[+] Loaded {count} sample IOCs.")


def cmd_add(args):
    init_db()
    ioc_id = add_ioc(
        ioc_type=args.type,
        value=args.value,
        threat_type=args.threat_type,
        severity=args.severity,
        confidence=args.confidence,
        source=args.source,
        description=args.description or "",
        tags=args.tags or "",
    )
    print(f"[+] IOC added with ID: {ioc_id}")


def cmd_search(args):
    init_db()
    results = search_iocs(
        query=args.query,
        ioc_type=args.type,
        severity=args.severity,
        source=args.source,
        limit=args.limit,
    )
    if not results:
        print("[-] No IOCs found.")
        return

    print(f"\n{'ID':<5} {'Type':<8} {'Value':<45} {'Severity':<10} {'Confidence':<11} {'Source':<15} {'Threat':<12}")
    print("-" * 110)
    for ioc in results:
        val = ioc["value"][:42] + "..." if len(ioc["value"]) > 45 else ioc["value"]
        print(f"{ioc['id']:<5} {ioc['type']:<8} {val:<45} {ioc['severity']:<10} {ioc['confidence']:<11} {ioc['source']:<15} {ioc['threat_type']:<12}")
    print(f"\nTotal: {len(results)} IOC(s)")


def cmd_info(args):
    init_db()
    ioc = get_ioc_by_id(args.id)
    if not ioc:
        print(f"[-] IOC with ID {args.id} not found.")
        return

    print(f"\n--- IOC Detail (ID: {ioc['id']}) ---")
    for key, val in ioc.items():
        print(f"  {key:<15}: {val}")


def cmd_delete(args):
    init_db()
    if delete_ioc(args.id):
        print(f"[+] IOC {args.id} deactivated.")
    else:
        print(f"[-] IOC {args.id} not found.")


def cmd_export(args):
    init_db()
    results = search_iocs(
        ioc_type=args.type,
        severity=args.severity,
        active_only=True,
        limit=args.limit,
    )
    if not results:
        print("[-] No IOCs to export.")
        return

    stix_json = export_to_stix_json(results)

    if args.output:
        with open(args.output, "w") as f:
            f.write(stix_json)
        print(f"[+] Exported {len(results)} IOCs to {args.output}")
    else:
        print(stix_json)


def cmd_stats(args):
    init_db()
    stats = get_statistics()

    print("\n=== Threat Intelligence Statistics ===\n")
    print(f"Total active IOCs: {stats['total']}\n")

    print("By Type:")
    for t, c in sorted(stats["by_type"].items()):
        bar = "#" * min(c * 2, 40)
        print(f"  {t:<10} {c:>4}  {bar}")

    print("\nBy Severity:")
    for s, c in sorted(stats["by_severity"].items()):
        bar = "#" * min(c * 2, 40)
        print(f"  {s:<10} {c:>4}  {bar}")

    print("\nBy Source:")
    for s, c in sorted(stats["by_source"].items()):
        bar = "#" * min(c * 2, 40)
        print(f"  {s:<15} {c:>4}  {bar}")

    if stats["daily_counts"]:
        print("\nRecent Activity (last 7 days):")
        for entry in stats["daily_counts"][:7]:
            bar = "#" * min(entry["count"] * 2, 40)
            print(f"  {entry['date']}  {entry['count']:>4}  {bar}")


def main():
    parser = argparse.ArgumentParser(
        description="Threat Intelligence Platform - IOC Management CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # init
    p_init = subparsers.add_parser("init", help="Initialize database")
    p_init.add_argument("--sample", action="store_true", help="Load sample IOC data")

    # add
    p_add = subparsers.add_parser("add", help="Add a new IOC")
    p_add.add_argument("type", choices=["ip", "domain", "md5", "sha256", "url", "email"])
    p_add.add_argument("value", help="IOC value")
    p_add.add_argument("--threat-type", default="unknown", help="Threat type (e.g., malware, phishing, c2)")
    p_add.add_argument("--severity", choices=["low", "medium", "high", "critical"], default="medium")
    p_add.add_argument("--confidence", type=int, default=50, help="Confidence score (0-100)")
    p_add.add_argument("--source", default="manual", help="Intelligence source")
    p_add.add_argument("--description", help="IOC description")
    p_add.add_argument("--tags", help="Comma-separated tags")

    # search
    p_search = subparsers.add_parser("search", help="Search IOCs")
    p_search.add_argument("query", nargs="?", help="Search query")
    p_search.add_argument("--type", choices=["ip", "domain", "md5", "sha256", "url", "email"])
    p_search.add_argument("--severity", choices=["low", "medium", "high", "critical"])
    p_search.add_argument("--source", help="Filter by source")
    p_search.add_argument("--limit", type=int, default=50)

    # info
    p_info = subparsers.add_parser("info", help="Show IOC details")
    p_info.add_argument("id", type=int, help="IOC ID")

    # delete
    p_del = subparsers.add_parser("delete", help="Deactivate an IOC")
    p_del.add_argument("id", type=int, help="IOC ID")

    # export
    p_export = subparsers.add_parser("export", help="Export IOCs to STIX 2.1 JSON")
    p_export.add_argument("--type", choices=["ip", "domain", "md5", "sha256", "url", "email"])
    p_export.add_argument("--severity", choices=["low", "medium", "high", "critical"])
    p_export.add_argument("--output", "-o", help="Output file path")
    p_export.add_argument("--limit", type=int, default=100)

    # stats
    subparsers.add_parser("stats", help="Show IOC statistics")

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        return

    commands = {
        "init": cmd_init, "add": cmd_add, "search": cmd_search,
        "info": cmd_info, "delete": cmd_delete, "export": cmd_export,
        "stats": cmd_stats,
    }
    commands[args.command](args)


if __name__ == "__main__":
    main()
