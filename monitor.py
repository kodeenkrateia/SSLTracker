"""Orchestration for SSL checks, Slack alerts, and periodic background monitoring."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import logging
from pathlib import Path
import threading
import time
from typing import Any

import database
import notifier
import ssl_checker

logger = logging.getLogger(__name__)


def _effective_warning_days(
    website: dict[str, Any], settings: dict[str, str]
) -> int:
    if website.get("warning_days") is not None:
        return int(website["warning_days"])
    try:
        return int(settings.get("warning_days", "30"))
    except ValueError:
        return 30


def check_single_website(
    website_id: int,
    *,
    send_alert: bool = False,
    force_alert: bool = False,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Check one website's SSL certificate, save results, and optionally alert Slack."""
    website = database.get_website(website_id, db_path)
    if not website:
        return None

    settings = database.get_settings(db_path)
    warning_days = _effective_warning_days(website, settings)

    result = ssl_checker.check_website_ssl(
        website["hostname"],
        port=int(website["port"]),
        warning_days=warning_days,
    )

    updated = database.save_check_result(
        website_id,
        status=result.status,
        issuer=result.issuer,
        subject=result.subject,
        valid_from=result.valid_from,
        expires_at=result.expires_at,
        days_remaining=result.days_remaining,
        verified=result.verified,
        last_error=result.last_error,
        db_path=db_path,
    )

    alert_result: dict[str, Any] | None = None
    if updated and (send_alert or force_alert):
        alert_result = notifier.notify_website(
            updated, settings, force=force_alert, db_path=db_path
        )
        # Re-read in case last_alerted_at was updated
        updated = database.get_website(website_id, db_path) or updated

    return {"website": updated, "alert": alert_result}


def check_all_websites(
    *,
    send_alerts: bool = True,
    force_alerts: bool = False,
    max_workers: int = 8,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Check all tracked websites concurrently and dispatch Slack alerts as needed."""
    websites = database.list_websites(db_path)
    if not websites:
        return {
            "checked": 0,
            "alerts_sent": 0,
            "alerts_failed": 0,
            "results": [],
        }

    settings = database.get_settings(db_path)
    worker_count = min(max_workers, max(1, len(websites)))

    def _run_check(site: dict[str, Any]) -> tuple[dict[str, Any], ssl_checker.SSLCheckResult]:
        warn_days = _effective_warning_days(site, settings)
        res = ssl_checker.check_website_ssl(
            site["hostname"],
            port=int(site["port"]),
            warning_days=warn_days,
        )
        return site, res

    checked_items: list[dict[str, Any]] = []
    alerts_sent = 0
    alerts_failed = 0

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = [executor.submit(_run_check, site) for site in websites]
        for future in as_completed(futures):
            site, res = future.result()
            updated = database.save_check_result(
                site["id"],
                status=res.status,
                issuer=res.issuer,
                subject=res.subject,
                valid_from=res.valid_from,
                expires_at=res.expires_at,
                days_remaining=res.days_remaining,
                verified=res.verified,
                last_error=res.last_error,
                db_path=db_path,
            )
            if not updated:
                continue

            alert_res: dict[str, Any] | None = None
            if send_alerts or force_alerts:
                alert_res = notifier.notify_website(
                    updated, settings, force=force_alerts, db_path=db_path
                )
                if alert_res.get("sent"):
                    alerts_sent += 1
                    updated = database.get_website(site["id"], db_path) or updated
                elif not alert_res.get("skipped"):
                    alerts_failed += 1

            checked_items.append({"website": updated, "alert": alert_res})

    return {
        "checked": len(checked_items),
        "alerts_sent": alerts_sent,
        "alerts_failed": alerts_failed,
        "results": checked_items,
    }


class BackgroundMonitor:
    """Periodic background SSL check runner driven by SQLite settings."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = db_path
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_run_monotonic = 0.0

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._last_run_monotonic = time.monotonic()
        self._thread = threading.Thread(
            target=self._loop, name="ssl-background-monitor", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _loop(self) -> None:
        while not self._stop_event.wait(30.0):
            try:
                settings = database.get_settings(self.db_path)
                interval_minutes = int(
                    settings.get("check_interval_minutes", "60") or 0
                )
                if interval_minutes <= 0:
                    continue
                elapsed = time.monotonic() - self._last_run_monotonic
                if elapsed >= interval_minutes * 60:
                    self._last_run_monotonic = time.monotonic()
                    logger.info("Running scheduled background SSL check...")
                    summary = check_all_websites(
                        send_alerts=True, db_path=self.db_path
                    )
                    logger.info(
                        "Scheduled SSL check complete: checked=%s alerts_sent=%s",
                        summary["checked"],
                        summary["alerts_sent"],
                    )
            except Exception:
                logger.exception("Error during scheduled background SSL check")
