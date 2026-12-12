"""Flask web application and REST API for the SSL Certificate Expiry Tracker."""

from __future__ import annotations

import argparse
import logging
from pathlib import Path
import sqlite3
from typing import Any

from flask import Flask, jsonify, render_template, request

import database
import monitor
import notifier
import ssl_checker

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


def _compute_summary(websites: list[dict[str, Any]]) -> dict[str, int]:
    counts = {
        "total": len(websites),
        "healthy": 0,
        "expiring": 0,
        "expired": 0,
        "error": 0,
        "pending": 0,
    }
    for site in websites:
        status = site.get("status", "pending")
        if status in counts:
            counts[status] += 1
    return counts


def _parse_optional_int(
    value: Any,
    field_name: str,
    *,
    min_value: int = 0,
    max_value: int = 100000,
) -> int | None:
    if value is None or str(value).strip() == "":
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be a valid integer.") from exc
    if parsed < min_value or parsed > max_value:
        raise ValueError(
            f"{field_name} must be between {min_value} and {max_value}."
        )
    return parsed


def create_app(
    db_path: str | Path | None = None,
    *,
    start_background_monitor: bool = False,
) -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__)
    app.config["DB_PATH"] = db_path

    database.init_db(db_path)

    bg_monitor: monitor.BackgroundMonitor | None = None
    if start_background_monitor:
        bg_monitor = monitor.BackgroundMonitor(db_path=db_path)
        bg_monitor.start()
    app.config["BACKGROUND_MONITOR"] = bg_monitor

    def _db() -> str | Path | None:
        return app.config.get("DB_PATH")

    @app.get("/")
    def index() -> str:
        return render_template("index.html")

    @app.get("/api/dashboard")
    def api_dashboard():
        websites = database.list_websites(_db())
        settings = database.get_settings(_db())
        alert_logs = database.list_alert_logs(limit=40, db_path=_db())
        return jsonify(
            {
                "websites": websites,
                "summary": _compute_summary(websites),
                "settings": settings,
                "alert_logs": alert_logs,
            }
        )

    @app.get("/api/websites")
    def api_list_websites():
        websites = database.list_websites(_db())
        return jsonify(
            {
                "websites": websites,
                "summary": _compute_summary(websites),
            }
        )

    @app.post("/api/websites")
    def api_add_website():
        data = request.get_json(silent=True) or {}
        raw_target = data.get("url") or data.get("hostname") or ""
        name = (data.get("name") or "").strip() or None
        check_now = bool(data.get("check_now", True))
        send_alert = bool(data.get("send_alert", False))

        try:
            explicit_port = _parse_optional_int(
                data.get("port"), "Port", min_value=1, max_value=65535
            )
            warning_days = _parse_optional_int(
                data.get("warning_days"),
                "Warning threshold (days)",
                min_value=1,
                max_value=3650,
            )
            hostname, port = ssl_checker.normalize_target(
                raw_target, explicit_port=explicit_port
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        try:
            website = database.add_website(
                hostname=hostname,
                port=port,
                name=name,
                warning_days=warning_days,
                db_path=_db(),
            )
        except sqlite3.IntegrityError:
            return (
                jsonify(
                    {
                        "error": f"Website '{hostname}:{port}' is already being tracked."
                    }
                ),
                409,
            )

        alert_result = None
        if check_now:
            checked = monitor.check_single_website(
                website["id"],
                send_alert=send_alert,
                db_path=_db(),
            )
            if checked and checked["website"]:
                website = checked["website"]
                alert_result = checked["alert"]

        return jsonify({"website": website, "alert": alert_result}), 201

    @app.put("/api/websites/<int:website_id>")
    def api_update_website(website_id: int):
        existing = database.get_website(website_id, _db())
        if not existing:
            return jsonify({"error": "Website not found."}), 404

        data = request.get_json(silent=True) or {}
        name = data.get("name")
        raw_target = data.get("url") or data.get("hostname")
        recheck = bool(data.get("check_now", True))

        try:
            explicit_port = _parse_optional_int(
                data.get("port"), "Port", min_value=1, max_value=65535
            )
            clear_warning = "warning_days" in data and (
                data["warning_days"] is None
                or str(data["warning_days"]).strip() == ""
            )
            warning_days = (
                None
                if clear_warning
                else _parse_optional_int(
                    data.get("warning_days"),
                    "Warning threshold (days)",
                    min_value=1,
                    max_value=3650,
                )
            )

            hostname = None
            port = explicit_port
            if raw_target is not None and str(raw_target).strip() != "":
                hostname, parsed_port = ssl_checker.normalize_target(
                    str(raw_target), explicit_port=explicit_port
                )
                port = parsed_port
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        try:
            updated = database.update_website_config(
                website_id,
                name=name,
                hostname=hostname,
                port=port,
                warning_days=warning_days,
                clear_warning_days=clear_warning,
                db_path=_db(),
            )
        except sqlite3.IntegrityError:
            return (
                jsonify({"error": "Another tracked website already uses that host and port."}),
                409,
            )

        if updated and recheck:
            checked = monitor.check_single_website(website_id, db_path=_db())
            if checked and checked["website"]:
                updated = checked["website"]

        return jsonify({"website": updated})

    @app.delete("/api/websites/<int:website_id>")
    def api_delete_website(website_id: int):
        deleted = database.delete_website(website_id, _db())
        if not deleted:
            return jsonify({"error": "Website not found."}), 404
        return jsonify({"deleted": True, "id": website_id})

    @app.post("/api/websites/<int:website_id>/check")
    def api_check_website(website_id: int):
        data = request.get_json(silent=True) or {}
        send_alert = bool(data.get("send_alert", False))
        checked = monitor.check_single_website(
            website_id, send_alert=send_alert, db_path=_db()
        )
        if not checked:
            return jsonify({"error": "Website not found."}), 404
        return jsonify(checked)

    @app.post("/api/websites/<int:website_id>/alert")
    def api_alert_website(website_id: int):
        website = database.get_website(website_id, _db())
        if not website:
            return jsonify({"error": "Website not found."}), 404

        settings = database.get_settings(_db())
        result = notifier.notify_website(
            website, settings, force=True, db_path=_db()
        )
        status_code = 200 if result["sent"] else 400
        return jsonify(result), status_code

    @app.post("/api/check-all")
    def api_check_all():
        data = request.get_json(silent=True) or {}
        send_alerts = bool(data.get("send_alerts", True))
        force_alerts = bool(data.get("force_alerts", False))
        summary = monitor.check_all_websites(
            send_alerts=send_alerts,
            force_alerts=force_alerts,
            db_path=_db(),
        )
        return jsonify(summary)

    @app.get("/api/settings")
    def api_get_settings():
        return jsonify({"settings": database.get_settings(_db())})

    @app.put("/api/settings")
    def api_update_settings():
        data = request.get_json(silent=True) or {}
        updates: dict[str, str] = {}

        try:
            if "slack_webhook_url" in data:
                updates["slack_webhook_url"] = notifier.validate_webhook_url(
                    str(data["slack_webhook_url"])
                )
            if "warning_days" in data:
                val = _parse_optional_int(
                    data["warning_days"],
                    "Default warning threshold (days)",
                    min_value=1,
                    max_value=3650,
                )
                if val is None:
                    raise ValueError("Default warning threshold is required.")
                updates["warning_days"] = str(val)
            if "check_interval_minutes" in data:
                val = _parse_optional_int(
                    data["check_interval_minutes"],
                    "Auto-check interval (minutes)",
                    min_value=0,
                    max_value=43200,
                )
                if val is None:
                    raise ValueError("Auto-check interval is required.")
                updates["check_interval_minutes"] = str(val)
            if "alert_cooldown_hours" in data:
                val = _parse_optional_int(
                    data["alert_cooldown_hours"],
                    "Alert cooldown (hours)",
                    min_value=0,
                    max_value=720,
                )
                if val is None:
                    raise ValueError("Alert cooldown is required.")
                updates["alert_cooldown_hours"] = str(val)
            if "alert_on_error" in data:
                raw_bool = data["alert_on_error"]
                is_true = (
                    raw_bool
                    if isinstance(raw_bool, bool)
                    else str(raw_bool).lower() in {"true", "1", "yes", "on"}
                )
                updates["alert_on_error"] = "true" if is_true else "false"
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        saved = database.update_settings(updates, _db())
        return jsonify({"settings": saved})

    @app.post("/api/settings/test-webhook")
    def api_test_webhook():
        data = request.get_json(silent=True) or {}
        override_url = data.get("slack_webhook_url")
        result = notifier.send_test_alert(
            webhook_url=override_url,
            db_path=_db(),
        )
        status_code = 200 if result["sent"] else 400
        return jsonify(result), status_code

    @app.get("/api/alerts")
    def api_alert_logs():
        logs = database.list_alert_logs(limit=50, db_path=_db())
        return jsonify({"alert_logs": logs})

    return app


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the SSL Certificate Expiry Tracker web app."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="Bind port (default: 5000)")
    parser.add_argument(
        "--db",
        default=None,
        help="Path to SQLite database file (default: ssl_tracker.db)",
    )
    parser.add_argument(
        "--no-background",
        action="store_true",
        help="Disable the periodic background SSL check thread.",
    )
    args = parser.parse_args()

    flask_app = create_app(
        db_path=args.db,
        start_background_monitor=not args.no_background,
    )
    print(f"SSL Certificate Tracker running at http://{args.host}:{args.port}")
    flask_app.run(host=args.host, port=args.port, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
