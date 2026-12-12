# SSL Certificate Tracker

A lightweight Python + SQLite web application to monitor SSL certificates for your websites and send expiration alerts to a Slack channel via Incoming Webhooks.

## Features

- **Website Tracking (SQLite)**: Add, edit, search, filter, and delete websites (`https://example.com`, `example.com`, or custom ports like `api.example.com:8443`).
- **SSL Inspection**: Reads certificate expiration dates, days remaining, issuer, subject, and verification errors (still inspects expired/self-signed certs to report exact expiration dates).
- **Slack Webhook Alerts**:
  - Configure a Slack Incoming Webhook URL directly in the UI.
  - Send a one-click **Test Alert** to verify your Slack channel integration.
  - Sends rich Slack Block Kit notifications for expiring, expired, or failing certificates.
  - Configurable default warning threshold (e.g., 30 days), per-website warning overrides, and alert cooldown to prevent duplicate spam.
  - Delivery history logged in SQLite.
- **Automatic & Scheduled Checks**:
  - Built-in background checker thread (configurable interval in minutes).
  - Standalone CLI (`check_cli.py`) for cron or Windows Task Scheduler.

## Quick Start

1. Install dependencies (optional if already installed in your Python environment):

   ```bash
   pip install -r requirements.txt
   ```

2. Start the web app:

   ```bash
   python app.py
   ```

3. Open [http://127.0.0.1:5000](http://127.0.0.1:5000) in your browser.

## Setting Up Slack Alerts

1. Create a Slack Incoming Webhook in your workspace (`https://api.slack.com/messaging/webhooks`) and select the target channel.
2. Copy the webhook URL (`https://hooks.slack.com/services/...`).
3. Paste it into **Slack Webhook & Alerts** in the web dashboard, click **Save Settings**, and click **Send Test Alert**.

## CLI Runner (Cron / Windows Task Scheduler)

Run checks and trigger Slack alerts from the command line without keeping the web server open:

```bash
python check_cli.py
```

Options:
- `--db <path>`: Use a custom SQLite database file path.
- `--no-alerts`: Update certificate statuses in SQLite without sending Slack alerts.
- `--force-alerts`: Ignore cooldown and send Slack alerts immediately.

## Running Tests

```bash
python -m pytest -v
```
