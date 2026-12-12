"""SQLite database layer for the SSL Certificate Expiry Tracker."""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "ssl_tracker.db"

DEFAULT_SETTINGS: dict[str, str] = {
    "slack_webhook_url": "",
    "warning_days": "30",
    "check_interval_minutes": "60",
    "alert_cooldown_hours": "24",
    "alert_on_error": "true",
}


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def get_db_path(db_path: str | Path | None = None) -> Path:
    """Resolve the active SQLite database path."""
    if db_path is not None:
        return Path(db_path)
    env_path = os.environ.get("SSL_TRACKER_DB")
    if env_path:
        return Path(env_path)
    return DEFAULT_DB_PATH


@contextmanager
def get_connection(db_path: str | Path | None = None) -> Iterator[sqlite3.Connection]:
    """Yield a configured SQLite connection with WAL mode and Row factory."""
    path = get_db_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str | Path | None = None) -> None:
    """Initialize SQLite tables and default settings."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS websites (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                hostname TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 443,
                warning_days INTEGER,
                status TEXT NOT NULL DEFAULT 'pending',
                issuer TEXT,
                subject TEXT,
                valid_from TEXT,
                expires_at TEXT,
                days_remaining INTEGER,
                verified INTEGER,
                last_error TEXT,
                last_checked_at TEXT,
                last_alerted_at TEXT,
                created_at TEXT NOT NULL,
                UNIQUE(hostname, port)
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alert_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                website_id INTEGER,
                website_label TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                status TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE SET NULL
            );
            """
        )

        for key, value in DEFAULT_SETTINGS.items():
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                (key, value),
            )


def get_settings(db_path: str | Path | None = None) -> dict[str, str]:
    """Return all settings merged with defaults."""
    settings = dict(DEFAULT_SETTINGS)
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
        for row in rows:
            settings[row["key"]] = row["value"]
    return settings


def update_settings(
    updates: dict[str, Any], db_path: str | Path | None = None
) -> dict[str, str]:
    """Persist allowed settings keys and return the updated settings."""
    with get_connection(db_path) as conn:
        for key, value in updates.items():
            if key in DEFAULT_SETTINGS:
                conn.execute(
                    """
                    INSERT INTO settings (key, value) VALUES (?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                    """,
                    (key, str(value)),
                )
    return get_settings(db_path)


def list_websites(db_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Return all tracked websites ordered by urgency (expired/expiring first)."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT * FROM websites
            ORDER BY
                CASE status
                    WHEN 'expired' THEN 0
                    WHEN 'error' THEN 1
                    WHEN 'expiring' THEN 2
                    WHEN 'pending' THEN 3
                    WHEN 'healthy' THEN 4
                    ELSE 5
                END,
                COALESCE(days_remaining, 999999) ASC,
                name COLLATE NOCASE ASC
            """
        ).fetchall()
    return [dict(row) for row in rows]


def get_website(
    website_id: int, db_path: str | Path | None = None
) -> dict[str, Any] | None:
    """Return a single website record by ID, or None if not found."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM websites WHERE id = ?", (website_id,)
        ).fetchone()
    return dict(row) if row else None


def add_website(
    hostname: str,
    port: int = 443,
    name: str | None = None,
    warning_days: int | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Insert a new website to monitor and return the created row."""
    clean_name = (name or "").strip() or hostname
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO websites (name, hostname, port, warning_days, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (clean_name, hostname, port, warning_days, now),
        )
        website_id = int(cursor.lastrowid)
        row = conn.execute(
            "SELECT * FROM websites WHERE id = ?", (website_id,)
        ).fetchone()
    return dict(row)


def update_website_config(
    website_id: int,
    name: str | None = None,
    hostname: str | None = None,
    port: int | None = None,
    warning_days: int | None = None,
    clear_warning_days: bool = False,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Update user-editable fields for a website."""
    existing = get_website(website_id, db_path)
    if not existing:
        return None

    new_hostname = hostname if hostname is not None else existing["hostname"]
    new_port = port if port is not None else existing["port"]
    new_name = (name.strip() if name is not None else existing["name"]) or new_hostname
    if clear_warning_days:
        new_warning_days = None
    elif warning_days is not None:
        new_warning_days = warning_days
    else:
        new_warning_days = existing["warning_days"]

    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE websites
            SET name = ?, hostname = ?, port = ?, warning_days = ?
            WHERE id = ?
            """,
            (new_name, new_hostname, new_port, new_warning_days, website_id),
        )
        row = conn.execute(
            "SELECT * FROM websites WHERE id = ?", (website_id,)
        ).fetchone()
    return dict(row) if row else None


def save_check_result(
    website_id: int,
    *,
    status: str,
    issuer: str | None = None,
    subject: str | None = None,
    valid_from: str | None = None,
    expires_at: str | None = None,
    days_remaining: int | None = None,
    verified: bool | None = None,
    last_error: str | None = None,
    checked_at: str | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Store the outcome of an SSL check for a website."""
    now = checked_at or utc_now_iso()
    verified_int = None if verified is None else (1 if verified else 0)
    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE websites
            SET status = ?,
                issuer = ?,
                subject = ?,
                valid_from = ?,
                expires_at = ?,
                days_remaining = ?,
                verified = ?,
                last_error = ?,
                last_checked_at = ?
            WHERE id = ?
            """,
            (
                status,
                issuer,
                subject,
                valid_from,
                expires_at,
                days_remaining,
                verified_int,
                last_error,
                now,
                website_id,
            ),
        )
        row = conn.execute(
            "SELECT * FROM websites WHERE id = ?", (website_id,)
        ).fetchone()
    return dict(row) if row else None


def mark_website_alerted(
    website_id: int,
    alerted_at: str | None = None,
    db_path: str | Path | None = None,
) -> None:
    """Update the last_alerted_at timestamp for a website."""
    ts = alerted_at or utc_now_iso()
    with get_connection(db_path) as conn:
        conn.execute(
            "UPDATE websites SET last_alerted_at = ? WHERE id = ?",
            (ts, website_id),
        )


def delete_website(website_id: int, db_path: str | Path | None = None) -> bool:
    """Delete a website by ID. Returns True if a row was deleted."""
    with get_connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM websites WHERE id = ?", (website_id,))
    return cursor.rowcount > 0


def add_alert_log(
    *,
    website_id: int | None,
    website_label: str,
    alert_type: str,
    status: str,
    message: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Record a Slack alert attempt in alert_logs."""
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO alert_logs (
                website_id, website_label, alert_type, status, message, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (website_id, website_label, alert_type, status, message, now),
        )
        log_id = int(cursor.lastrowid)
        row = conn.execute(
            "SELECT * FROM alert_logs WHERE id = ?", (log_id,)
        ).fetchone()
    return dict(row)


def list_alert_logs(
    limit: int = 50, db_path: str | Path | None = None
) -> list[dict[str, Any]]:
    """Return the most recent Slack alert logs."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM alert_logs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]
