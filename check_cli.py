"""CLI runner to check all SSL certificates and send Slack alerts.

Useful for scheduling via cron or Windows Task Scheduler.
"""

from __future__ import annotations

import argparse
import sys

import database
import monitor


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check SSL certificates for all tracked websites and send Slack alerts."
    )
    parser.add_argument(
        "--db",
        default=None,
        help="Path to SQLite database file (default: ssl_tracker.db).",
    )
    parser.add_argument(
        "--no-alerts",
        action="store_true",
        help="Check SSL certificates without sending Slack notifications.",
    )
    parser.add_argument(
        "--force-alerts",
        action="store_true",
        help="Ignore cooldown and send Slack alerts for all sites.",
    )
    args = parser.parse_args(argv)

    database.init_db(args.db)
    summary = monitor.check_all_websites(
        send_alerts=not args.no_alerts,
        force_alerts=args.force_alerts,
        db_path=args.db,
    )

    print(
        f"Checked {summary['checked']} website(s) | "
        f"Alerts sent: {summary['alerts_sent']} | "
        f"Alerts failed: {summary['alerts_failed']}"
    )

    has_issues = False
    for item in summary["results"]:
        site = item["website"]
        host = (
            site["hostname"]
            if site["port"] == 443
            else f"{site['hostname']}:{site['port']}"
        )
        days = site["days_remaining"]
        days_text = f"{days}d" if days is not None else "n/a"
        status = site["status"].upper()
        if site["status"] in {"expired", "expiring", "error"}:
            has_issues = True
        err = f" — {site['last_error']}" if site.get("last_error") else ""
        print(f"  [{status:<8}] {site['name']} ({host}) | days={days_text}{err}")

    return 1 if has_issues else 0


if __name__ == "__main__":
    sys.exit(main())
