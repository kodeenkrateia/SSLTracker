# SSL Certificate Tracker — Complete Guide & Code Walkthrough

This document explains how every part of the **SSL Certificate Tracker** works, from the SQLite database and TLS certificate inspection to Slack webhook alerts, the Flask web API, the frontend dashboard, and the automated tests.

---

## 1. High-Level Architecture

The app is intentionally split into small, single-purpose Python modules with zero external build tools and a single local SQLite file (`ssl_tracker.db`).

```mermaid
flowchart TD
    Browser["Web Browser\n(index.html + style.css + app.js)"] <-->|"HTTP / JSON API"| App["app.py\n(Flask Web Server)"]
    CLI["check_cli.py\n(Cron / Task Scheduler)"] --> Monitor["monitor.py\n(Check & Alert Orchestrator)"]
    App --> Monitor
    App --> DB["database.py\n(SQLite: ssl_tracker.db)"]
    App --> Notifier["notifier.py\n(Slack Webhook Client)"]
    Monitor -->|"ThreadPoolExecutor"| Checker["ssl_checker.py\n(TLS Handshake + X.509 Parser)"]
    Monitor --> Notifier
    Monitor --> DB
    Notifier --> DB
    Checker -->|"TCP/TLS Port 443"| Sites["Monitored Websites"]
    Notifier -->|"HTTPS POST (Block Kit JSON)"| Slack["Slack Channel\n(Incoming Webhook)"]
```

### How the pieces fit together
- **Storage (`database.py`)**: Reads and writes everything to one SQLite file (`ssl_tracker.db`).
- **SSL Inspection (`ssl_checker.py`)**: Connects to a website over TLS, pulls its X.509 certificate, and figures out when it expires.
- **Slack Alerts (`notifier.py`)**: Formats alerts as rich Slack messages and posts them to your Slack webhook URL while respecting cooldown rules.
- **Orchestration (`monitor.py`)**: Combines the three modules above—checking sites in parallel and running periodic background checks.
- **Interfaces (`app.py`, `templates/`, `static/`, `check_cli.py`)**: Exposes the functionality through both a browser dashboard and a command-line script.

---

## 2. Database Layer (`database.py`)

`database.py` uses Python's built-in `sqlite3` library directly (no heavy ORM required).

### Tables Created by `init_db()`

1. **`websites`** — One row per tracked site:
   - **Config columns**: `id`, `name`, `hostname`, `port` (default `443`), `warning_days` (optional per-site override; `NULL` means use the global default).
   - **Latest SSL check columns**: `status` (`pending`, `healthy`, `expiring`, `expired`, `error`), `issuer`, `subject`, `valid_from`, `expires_at`, `days_remaining`, `verified` (`1` or `0`), `last_error`, `last_checked_at`.
   - **Alert tracking**: `last_alerted_at` (used to enforce alert cooldown so Slack is not spammed).
   - **Constraint**: `UNIQUE(hostname, port)` prevents adding the exact same host and port twice.

2. **`settings`** — Simple key/value store initialized with defaults:
   - `slack_webhook_url`: `""` (empty until you paste your Slack webhook link)
   - `warning_days`: `"30"` (alert when a cert has 30 days or fewer remaining)
   - `check_interval_minutes`: `"60"` (how often the background thread runs; `0` disables it)
   - `alert_cooldown_hours`: `"24"` (minimum hours between automatic alerts for the same site)
   - `alert_on_error`: `"true"` (whether to also alert Slack if a site is unreachable or has a TLS error)

3. **`alert_logs`** — Audit history of every Slack alert attempt:
   - Stores `website_id`, `website_label`, `alert_type` (`expiring`, `expired`, `error`, `test`, `manual`), `status` (`sent` or `failed`), `message`, and `created_at`.
   - Uses `ON DELETE SET NULL` on `website_id` so deleting a website preserves its past alert history.

### Notable Design Details
- **`get_connection()`**: A context manager that opens a connection, enables foreign keys (`PRAGMA foreign_keys = ON`) and Write-Ahead Logging (`PRAGMA journal_mode = WAL`), commits on success, rolls back on errors, and closes cleanly. WAL mode allows concurrent reads/writes from the web UI and the background checker thread without locking errors.
- **`list_websites()`**: Uses a SQL `CASE` expression to always sort the most urgent sites to the top (`expired` -> `error` -> `expiring` -> `pending` -> `healthy`), then by fewest `days_remaining`.
- **Database location**: Defaults to `ssl_tracker.db` in the project directory, or can be overridden via the `SSL_TRACKER_DB` environment variable or `--db` CLI flag.

---

## 3. SSL Inspection (`ssl_checker.py`)

`ssl_checker.py` handles user input cleanup and real TLS certificate inspection.

### Key Functions

1. **`normalize_target(raw_input, explicit_port=None)`**
   - Cleans whatever you type into a `(hostname, port)` tuple.
   - Examples:
     - `"example.com"` -> `("example.com", 443)`
     - `"https://sub.example.com/login"` -> `("sub.example.com", 443)`
     - `"api.example.com:8443"` -> `("api.example.com", 8443)`
   - Validates IPv4, IPv6, internationalized domain names (IDNA), and port range (`1`–`65535`).

2. **`fetch_certificate_der(hostname, port=443, timeout=8.0)`**
   - **Step 1 (Verified TLS)**: Opens a TCP socket and wraps it with `ssl.create_default_context()` (using `certifi`'s CA bundle). If the certificate is valid and trusted, it grabs the raw binary DER certificate via `ssock.getpeercert(binary_form=True)` and returns `(der_bytes, True, None)`.
   - **Step 2 (Unverified Fallback)**: If Step 1 fails with `SSLCertVerificationError` (for example, because the certificate is **already expired**, **self-signed**, or has a **hostname mismatch**), it saves the exact verification error message and reconnects with `CERT_NONE`. That way, the app can **still read and display the exact expiration date and issuer** instead of just showing a generic error.

3. **`parse_certificate_der(der_bytes)`**
   - Uses `cryptography.x509.load_der_x509_certificate()` to extract:
     - `valid_from` and `expires_at` (in UTC)
     - `issuer` (e.g., `Let's Encrypt (R11)`)
     - `subject` (Common Name or first Subject Alternative Name)

4. **`check_website_ssl(hostname, port=443, warning_days=30, timeout=8.0)`**
   - Computes `days_remaining = (expires_at - now).days`.
   - Assigns one of four statuses:
     - **`expired`**: `expires_at <= now`
     - **`error`**: Connection/DNS/TLS handshake failed, OR certificate failed verification (e.g., self-signed / wrong hostname)
     - **`expiring`**: Valid certificate, but `days_remaining <= warning_days`
     - **`healthy`**: Valid certificate with more than `warning_days` remaining

---

## 4. Slack Notifications (`notifier.py`)

`notifier.py` sends alerts to Slack via **Slack Incoming Webhooks** using the `requests` library.

### Key Functions

- **`validate_webhook_url(url)`**: Ensures non-empty webhook URLs start with `https://` (or `http://localhost` / `http://127.0.0.1` for local testing). Allowing an empty string lets you clear/disable Slack alerts.
- **`build_test_alert_payload()` & `build_website_alert_payload(website, warning_days)`**: Builds JSON payloads using **Slack Block Kit** (`header`, `section`, structured `fields`, error details block if applicable, and UTC `context` footer) plus a plain-text `text` fallback for Slack desktop/mobile notifications.
- **`should_send_alert(website, settings, force=False)`**:
  - If `force=True` (when you click the **Slack** button next to a site), always sends immediately.
  - Otherwise, only sends when status is `expired`, `expiring`, or `error` (if `alert_on_error` is enabled).
  - Checks `website["last_alerted_at"]` against `alert_cooldown_hours` so repeated background checks don't flood your Slack channel.
- **`send_slack_webhook(webhook_url, payload)`**: Performs `requests.post(url, json=payload, timeout=10)` and returns `(ok, message)`.
- **`notify_website(...)` & `send_test_alert(...)`**: Ties validation, cooldown checks, HTTP delivery, `alert_logs` recording, and updating `last_alerted_at` together.

---

## 5. Check Orchestrator & Background Scheduler (`monitor.py`)

`monitor.py` sits between the database, SSL checker, and Slack notifier so both the web server and CLI share the exact same behavior.

- **`check_single_website(website_id, send_alert=False, force_alert=False)`**: Checks one site, saves the result in SQLite, and optionally triggers a Slack alert.
- **`check_all_websites(send_alerts=True, force_alerts=False, max_workers=8)`**: Uses Python's `ThreadPoolExecutor` to inspect up to 8 websites concurrently (so checking 20 sites takes a couple of seconds instead of waiting one-by-one), saves each result, and dispatches Slack alerts where needed.
- **`BackgroundMonitor`**: A daemon thread started when you run `python app.py`. Every 30 seconds it wakes up, reads `check_interval_minutes` from SQLite (so changing the interval in the UI works immediately without restarting the server), and runs `check_all_websites(send_alerts=True)` whenever the interval has elapsed.

---

## 6. Web Server & REST API (`app.py`)

`app.py` defines a Flask application factory `create_app(db_path=None, start_background_monitor=False)` and a `main()` entry point.

### Endpoints

| Method | Endpoint | What It Does |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the HTML dashboard (`templates/index.html`). |
| `GET` | `/api/dashboard` | Returns all websites, KPI summary counts, current settings, and the latest 40 alert logs in one call. |
| `GET` | `/api/websites` | Lists all websites and summary counts. |
| `POST` | `/api/websites` | Validates & adds a website, and immediately checks its SSL certificate (`check_now=true` by default). |
| `PUT` | `/api/websites/<id>` | Updates a website's name, host/port, or custom warning threshold, and re-checks it. |
| `DELETE` | `/api/websites/<id>` | Deletes a website from SQLite. |
| `POST` | `/api/websites/<id>/check` | Re-checks a single website (and optionally alerts Slack). |
| `POST` | `/api/websites/<id>/alert` | Forces an immediate Slack alert for that website (bypasses cooldown). |
| `POST` | `/api/check-all` | Checks every tracked website concurrently and dispatches Slack alerts for expiring/expired/error sites. |
| `GET` | `/api/settings` | Fetches all saved settings. |
| `PUT` | `/api/settings` | Validates and saves the Slack webhook URL, warning days, cooldown, auto-check interval, and error-alert toggle. |
| `POST` | `/api/settings/test-webhook` | Sends a test message to Slack (uses the URL sent in the request body, or falls back to the saved URL). |
| `GET` | `/api/alerts` | Returns the latest 50 Slack alert logs. |

### Command-Line Flags for `python app.py`
- `--host 127.0.0.1` — Interface to bind to (use `0.0.0.0` to access from another machine on your network).
- `--port 5000` — Port to listen on.
- `--db path/to/file.db` — Custom SQLite file path.
- `--no-background` — Runs the web UI without the automatic background checker thread.

---

## 7. Standalone CLI Runner (`check_cli.py`)

If you prefer **Windows Task Scheduler** or **cron** instead of leaving the Flask server running, run:

```bash
python check_cli.py
```

- Initializes the DB if needed, checks all tracked sites concurrently, sends Slack alerts (respecting cooldown), and prints a summary table to the terminal.
- **Exit codes**: Returns `0` when all sites are healthy, or `1` if any site is `expiring`, `expired`, or `error` (useful for CI/monitoring scripts).
- Supports `--db <path>`, `--no-alerts`, and `--force-alerts`.

---

## 8. Frontend Dashboard (`templates/` & `static/`)

The UI is built with plain HTML, CSS, and vanilla JavaScript (no React/npm build pipeline or external CDN links required):

- **`templates/index.html`**: Semantic page layout containing:
  - Top bar with live Slack connection status indicator and **Check All & Alert** button.
  - 4 KPI cards (Total, Healthy, Expiring Soon, Expired / Errors).
  - **Add Website** bar.
  - **Tracked Websites** table with status filter tabs (`All`, `Expiring`, `Expired / Error`, `Healthy`) and live search box.
  - **Slack Webhook & Alerts** settings panel (with a Show/Hide toggle for the webhook URL, Save Settings, and Send Test Alert buttons).
  - **Recent Slack Alerts** feed.
  - **Edit Website** modal dialog and toast notification container.
- **`static/style.css`**: Clean responsive layout using CSS custom properties (`:root` variables), color-coded status badges, and mobile/tablet breakpoints.
- **`static/app.js`**:
  - Keeps client state (`websites`, `settings`, `alertLogs`, `filter`, `search`) in memory and refreshes via `fetch('/api/dashboard')`.
  - Uses `escapeHtml()` on every user-supplied or certificate-supplied string before inserting into HTML to prevent XSS.
  - Disables buttons while network requests are in flight (`Checking SSL...`, `Sending...`) and shows toast feedback on success or error.

---

## 9. Automated Tests (`tests/test_app.py`)

Run anytime with:

```bash
python -m pytest -v
```

### What Is Tested
- **`TestNormalizeTarget`**: Hostnames, URLs with paths, custom ports, explicit port overrides, and invalid host/port rejection.
- **`TestSSLChecker`**: Generates real, signed DER X.509 certificates in memory using `cryptography` (so tests run in <1 second without internet access) and verifies `healthy`, `expiring`, `expired`, unverified/self-signed, and DNS error cases.
- **`TestNotifier`**: Validates Slack webhook URLs and verifies that the cooldown window blocks duplicate alerts until expired (while `force=True` overrides it).
- **`TestFlaskAPI`**: Uses Flask's test client against a temporary SQLite file (`tmp_path`) to test HTML rendering, full website CRUD, duplicate detection, Slack webhook settings validation, test-webhook delivery, `check-all` alert deduplication, and SQLite `alert_logs`.
- **`TestCLI`**: Verifies `check_cli.main()` returns exit code `0` for healthy sites and `1` for expiring sites.

---

## 10. End-to-End Walkthroughs

### Flow A: Adding a Website
1. You enter `https://mysite.com` in the browser and click **+ Add & Check**.
2. `static/app.js` sends `POST /api/websites` to `app.py`.
3. `app.py` calls `ssl_checker.normalize_target()` -> `("mysite.com", 443)` and saves the row via `database.add_website()`.
4. `app.py` immediately calls `monitor.check_single_website()`, which opens a TLS connection to `mysite.com:443`, parses the X.509 cert, calculates `days_remaining`, and saves the result in SQLite.
5. `app.js` reloads `/api/dashboard` and updates the KPI cards and table.

### Flow B: Detecting an Expiring Certificate & Alerting Slack
1. Either you click **Check All & Alert**, the `BackgroundMonitor` timer fires, or `check_cli.py` runs.
2. `monitor.check_all_websites()` checks all sites in parallel.
3. Suppose `mysite.com` has **12 days remaining** and the warning threshold is **30 days**. `ssl_checker` marks its status as `expiring` and saves it to SQLite.
4. `notifier.notify_website()` checks `should_send_alert()`:
   - Status is `expiring` -> eligible.
   - Has it already been alerted within the last `alert_cooldown_hours` (default 24h)? If **no**, it builds a Slack Block Kit payload and POSTs it to your saved `slack_webhook_url`.
5. On HTTP 200 from Slack, `database.mark_website_alerted()` stamps `last_alerted_at = now` and `database.add_alert_log()` records the delivery so it appears in **Recent Slack Alerts**.
6. If another check runs 1 hour later, `should_send_alert()` sees `last_alerted_at` is within 24 hours and skips sending a duplicate alert.
