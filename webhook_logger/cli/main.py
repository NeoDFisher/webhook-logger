"""
webhook_logger/cli/main.py
---------------------------
CLI entry point — start server and query stored events.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

_RESET  = "\033[0m"
_BOLD   = "\033[1m"
_DIM    = "\033[2m"
_GREEN  = "\033[32m"
_YELLOW = "\033[33m"
_RED    = "\033[31m"
_CYAN   = "\033[36m"

_STATUS_COLOURS = {
    "valid":   _GREEN,
    "invalid": _RED,
    "skipped": _YELLOW,
}


def cmd_serve(args) -> int:
    from webhook_logger.server.app import WebhookConfig, create_server
    from webhook_logger.storage.database import EventStore

    store  = EventStore(args.db)
    config = WebhookConfig(
        github_secret=args.github_secret  or os.getenv("GITHUB_WEBHOOK_SECRET",  ""),
        stripe_secret=args.stripe_secret  or os.getenv("STRIPE_WEBHOOK_SECRET",  ""),
        generic_secret=args.generic_secret or os.getenv("GENERIC_WEBHOOK_SECRET", ""),
    )

    server = create_server(args.host, args.port, store, config)

    print(f"\n  {_BOLD}Webhook Logger{_RESET}")
    print(f"  {_DIM}Listening on http://{args.host}:{args.port}{_RESET}")
    print(f"  {_DIM}Database: {args.db}{_RESET}")
    print(f"\n  Endpoints:")
    print(f"  {_CYAN}POST /github{_RESET}            — receive GitHub webhooks")
    print(f"  {_CYAN}POST /stripe{_RESET}            — receive Stripe webhooks")
    print(f"  {_CYAN}POST /generic{_RESET}           — receive generic webhooks")
    print(f"  {_CYAN}GET  /events{_RESET}            — query stored events")
    print(f"  {_CYAN}GET  /events/<id>{_RESET}       — get single event")
    print(f"  {_CYAN}POST /events/<id>/replay{_RESET} — replay an event")
    print(f"  {_CYAN}GET  /dashboard{_RESET}         — event statistics")
    print(f"\n  {_DIM}Press Ctrl+C to stop{_RESET}\n")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Server stopped.")
    return 0


def cmd_events(args) -> int:
    from webhook_logger.models import EventQuery, WebhookSource
    from webhook_logger.storage.database import EventStore
    from datetime import datetime

    store = EventStore(args.db)

    source = WebhookSource(args.source) if args.source else None
    since  = datetime.fromisoformat(args.since) if args.since else None
    until  = datetime.fromisoformat(args.until) if args.until else None

    query  = EventQuery(
        source=source,
        event_type=args.type,
        since=since,
        until=until,
        limit=args.limit,
    )
    events = store.query(query)

    if not events:
        print(f"\n  {_DIM}No events found.{_RESET}")
        return 0

    print(f"\n  {_BOLD}{len(events)} event(s){_RESET}\n")
    print(f"  {'ID':<10} {'Source':<10} {'Type':<35} {'Status':<10} {'Received'}")
    print(f"  {'─' * 80}")

    for e in events:
        colour   = _STATUS_COLOURS.get(e.validation_status.value, _RESET)
        short_id = e.id[:8]
        received = e.received_at.strftime("%Y-%m-%d %H:%M:%S")
        print(
            f"  {_DIM}{short_id}{_RESET}  "
            f"{e.source.value:<10} "
            f"{e.event_type:<35} "
            f"{colour}{e.validation_status.value:<10}{_RESET} "
            f"{_DIM}{received}{_RESET}"
        )
    print()
    return 0


def cmd_dashboard(args) -> int:
    from webhook_logger.storage.database import EventStore

    store = EventStore(args.db)
    stats = store.get_stats()

    print(f"\n  {_BOLD}Webhook Dashboard{_RESET}\n")
    print(f"  {'Total events':<25} {_BOLD}{stats.total_events}{_RESET}")
    print(f"  {'Events last hour':<25} {stats.events_last_hour}")
    print(f"  {'Events today':<25} {stats.events_last_day}")
    print(f"  {'Invalid signatures':<25} {_RED}{stats.invalid_events}{_RESET}")
    print(f"  {'Replayed events':<25} {stats.replayed_events}")

    if stats.last_received_at:
        print(f"  {'Last received':<25} {_DIM}{stats.last_received_at.strftime('%Y-%m-%d %H:%M:%S')}{_RESET}")

    if stats.events_by_source:
        print(f"\n  {_BOLD}By source:{_RESET}")
        for source, count in stats.events_by_source.items():
            print(f"    {source:<15} {count}")

    if stats.events_by_type:
        print(f"\n  {_BOLD}Top event types:{_RESET}")
        for etype, count in list(stats.events_by_type.items())[:10]:
            print(f"    {etype:<35} {count}")

    print()
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webhook-logger",
        description="Receive, validate, and store webhook events.",
    )
    parser.add_argument(
        "--db", default="webhooks.db",
        help="SQLite database path (default: webhooks.db)",
    )

    sub = parser.add_subparsers(dest="command", metavar="command")
    sub.required = True

    # serve
    p = sub.add_parser("serve", help="Start the webhook receiver server")
    p.add_argument("--host",           default="0.0.0.0")
    p.add_argument("--port", "-p",     type=int, default=8080)
    p.add_argument("--github-secret",  default="", help="GitHub webhook secret")
    p.add_argument("--stripe-secret",  default="", help="Stripe webhook secret")
    p.add_argument("--generic-secret", default="", help="Generic webhook secret")

    # events
    p = sub.add_parser("events", help="Query stored events")
    p.add_argument("--source", choices=["github", "stripe", "generic"], default=None)
    p.add_argument("--type",   default=None, help="Filter by event type")
    p.add_argument("--since",  default=None, help="ISO date (e.g. 2024-11-01)")
    p.add_argument("--until",  default=None, help="ISO date")
    p.add_argument("--limit",  type=int, default=50)

    # dashboard
    sub.add_parser("dashboard", help="Show event statistics")

    return parser


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()
    handlers = {
        "serve":     cmd_serve,
        "events":    cmd_events,
        "dashboard": cmd_dashboard,
    }
    sys.exit(handlers[args.command](args))


if __name__ == "__main__":
    main()
