"""Slack Incoming Webhook notification logic."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests

import database


def validate_webhook_url(url: str) -> str:
    """Validate and normalize a Slack webhook URL.

    Empty string is allowed to clear/disable the webhook.
    """
    cleaned = (url or "").strip()
    if not cleaned:
        return ""

    parsed = urlparse(cleaned)
    is_local_http = parsed.scheme == "http" and parsed.hostname in {
        "localhost",
        "127.0.0.1",
    }
    if parsed.scheme != "https" and not is_local_http:
        raise ValueError(
            "Slack webhook URL must start with https:// (e.g., https://hooks.slack.com/services/...)."
        )
    if not parsed.netloc:
        raise ValueError("Slack webhook URL is missing a valid host.")
    return cleaned


def _format_expiry_date(iso_str: str | None) -> str:
    if not iso_str:
        return "Unknown"
    try:
        dt = datetime.fromisoformat(iso_str)
        return dt.strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return iso_str


def _host_display(website: dict[str, Any]) -> str:
    host = website["hostname"]
    port = website.get("port", 443)
    return host if port == 443 else f"{host}:{port}"


def build_test_alert_payload() -> dict[str, Any]:
    """Build a test Slack webhook payload."""
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return {
        "text": "SSL Certificate Tracker: Test Slack alert succeeded!",
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": "SSL Tracker - Test Alert",
                    "emoji": True,
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        "Your Slack Incoming Webhook is connected and ready to "
                        "deliver SSL certificate expiration alerts."
                    ),
                },
            },
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": f"Sent at {now_str}",
                    }
                ],
            },
        ],
    }


def build_website_alert_payload(
    website: dict[str, Any], warning_days: int
) -> dict[str, Any]:
    """Build a rich Slack Block Kit payload for a website SSL alert."""
    status = website.get("status", "unknown")
    host_display = _host_display(website)
    name = website.get("name") or host_display
    days = website.get("days_remaining")
    expires_str = _format_expiry_date(website.get("expires_at"))
    issuer = website.get("issuer") or "Unknown"
    last_error = website.get("last_error")

    if status == "expired":
        emoji = ":rotating_light:"
        headline = f"SSL Expired: {name}"
        if days is not None:
            summary = f"Certificate for *{host_display}* expired *{abs(days)} day(s) ago*."
        else:
            summary = f"Certificate for *{host_display}* has expired."
    elif status == "expiring":
        emoji = ":warning:"
        headline = f"SSL Expiring Soon: {name}"
        summary = (
            f"Certificate for *{host_display}* expires in *{days} day(s)* "
            f"(threshold: {warning_days} days)."
        )
    elif status == "error":
        emoji = ":x:"
        headline = f"SSL Check Failed: {name}"
        summary = f"Could not verify SSL certificate for *{host_display}*."
    else:
        emoji = ":white_check_mark:"
        headline = f"SSL Status Report: {name}"
        summary = (
            f"Certificate for *{host_display}* is valid "
            f"({days} day(s) remaining)."
            if days is not None
            else f"Current SSL status for *{host_display}*: {status}."
        )

    fields = [
        {"type": "mrkdwn", "text": f"*Website:*\n{name}"},
        {"type": "mrkdwn", "text": f"*Host:*\n`{host_display}`"},
        {"type": "mrkdwn", "text": f"*Status:*\n`{status.upper()}`"},
        {
            "type": "mrkdwn",
            "text": (
                f"*Days Remaining:*\n{days}"
                if days is not None
                else "*Days Remaining:*\nN/A"
            ),
        },
        {"type": "mrkdwn", "text": f"*Expires At:*\n{expires_str}"},
        {"type": "mrkdwn", "text": f"*Issuer:*\n{issuer}"},
    ]

    blocks: list[dict[str, Any]] = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": headline[:150], "emoji": True},
        },
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"{emoji} {summary}"},
        },
        {"type": "section", "fields": fields},
    ]

    if last_error:
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Details:*\n```{last_error}```",
                },
            }
        )

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    blocks.append(
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": f"SSL Certificate Tracker | {now_str}",
                }
            ],
        }
    )

    return {
        "text": f"{headline} — {summary.replace('*', '')}",
        "blocks": blocks,
    }


def send_slack_webhook(
    webhook_url: str, payload: dict[str, Any], timeout: float = 10.0
) -> tuple[bool, str]:
    """POST a JSON payload to a Slack Incoming Webhook URL."""
    url = validate_webhook_url(webhook_url)
    if not url:
        return False, "No Slack webhook URL is configured."

    try:
        response = requests.post(url, json=payload, timeout=timeout)
    except requests.RequestException as exc:
        return False, f"Network error sending Slack webhook: {exc}"

    if 200 <= response.status_code < 300:
        return True, "Alert delivered to Slack."

    snippet = (response.text or "").strip()[:200]
    return (
        False,
        f"Slack returned HTTP {response.status_code}: {snippet or 'Unknown error'}",
    )


def should_send_alert(
    website: dict[str, Any],
    settings: dict[str, str],
    *,
    force: bool = False,
    now: datetime | None = None,
) -> bool:
    """Determine whether an automatic Slack alert should be sent for a website."""
    if force:
        return True

    status = website.get("status")
    alert_on_error = settings.get("alert_on_error", "true").lower() == "true"

    if status not in {"expired", "expiring"} and not (
        status == "error" and alert_on_error
    ):
        return False

    cooldown_hours = max(0, int(settings.get("alert_cooldown_hours", "24") or 0))
    last_alerted = website.get("last_alerted_at")
    if cooldown_hours > 0 and last_alerted:
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        try:
            last_dt = datetime.fromisoformat(last_alerted)
            if last_dt.tzinfo is None:
                last_dt = last_dt.replace(tzinfo=timezone.utc)
            if current - last_dt < timedelta(hours=cooldown_hours):
                return False
        except ValueError:
            pass

    return True


def send_test_alert(
    webhook_url: str | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Send a test alert to Slack and log the attempt."""
    settings = database.get_settings(db_path)
    target_url = (
        webhook_url
        if webhook_url is not None
        else settings.get("slack_webhook_url", "")
    )
    try:
        validated_url = validate_webhook_url(target_url)
    except ValueError as exc:
        return {"sent": False, "message": str(exc)}

    if not validated_url:
        return {
            "sent": False,
            "message": "Please enter and save a Slack webhook URL first.",
        }

    payload = build_test_alert_payload()
    ok, msg = send_slack_webhook(validated_url, payload)
    database.add_alert_log(
        website_id=None,
        website_label="Slack Webhook Test",
        alert_type="test",
        status="sent" if ok else "failed",
        message=msg,
        db_path=db_path,
    )
    return {"sent": ok, "message": msg}


def notify_website(
    website: dict[str, Any],
    settings: dict[str, str] | None = None,
    *,
    force: bool = False,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Evaluate cooldown/status rules and dispatch a Slack alert for one website."""
    active_settings = settings or database.get_settings(db_path)
    webhook_url = active_settings.get("slack_webhook_url", "").strip()
    if not webhook_url:
        return {
            "sent": False,
            "skipped": not force,
            "message": "No Slack webhook URL configured.",
        }

    if not should_send_alert(website, active_settings, force=force):
        return {
            "sent": False,
            "skipped": True,
            "message": "Alert skipped (healthy status or within cooldown window).",
        }

    effective_warning_days = (
        website["warning_days"]
        if website.get("warning_days") is not None
        else int(active_settings.get("warning_days", "30") or 30)
    )
    payload = build_website_alert_payload(website, effective_warning_days)
    ok, msg = send_slack_webhook(webhook_url, payload)

    alert_type = "manual" if force else (website.get("status") or "alert")
    database.add_alert_log(
        website_id=website["id"],
        website_label=f"{website['name']} ({_host_display(website)})",
        alert_type=alert_type,
        status="sent" if ok else "failed",
        message=msg,
        db_path=db_path,
    )

    if ok:
        database.mark_website_alerted(website["id"], db_path=db_path)

    return {"sent": ok, "skipped": False, "message": msg}
