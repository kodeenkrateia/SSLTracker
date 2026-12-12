"""Unit and integration tests for the SSL Certificate Expiry Tracker."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch
import socket

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import pytest

import app as app_module
import check_cli
import database
import notifier
import ssl_checker


def _generate_cert_der(
    *,
    common_name: str = "example.com",
    issuer_org: str = "Test CA",
    not_before: datetime,
    not_after: datetime,
) -> bytes:
    """Create a real DER-encoded X.509 certificate for deterministic testing."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    )
    issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, issuer_org),
            x509.NameAttribute(NameOID.COMMON_NAME, f"{issuer_org} Root"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    path = tmp_path / "test_ssl.db"
    database.init_db(path)
    return path


@pytest.fixture
def client(db_path: Path):
    flask_app = app_module.create_app(
        db_path=db_path, start_background_monitor=False
    )
    flask_app.config["TESTING"] = True
    with flask_app.test_client() as test_client:
        yield test_client


class TestNormalizeTarget:
    def test_accepts_plain_hostname(self):
        assert ssl_checker.normalize_target("Example.COM") == ("example.com", 443)

    def test_accepts_https_url_with_path(self):
        assert ssl_checker.normalize_target("https://sub.example.com/login?a=1") == (
            "sub.example.com",
            443,
        )

    def test_accepts_custom_port_in_url(self):
        assert ssl_checker.normalize_target("api.example.com:8443") == (
            "api.example.com",
            8443,
        )

    def test_explicit_port_overrides_url_port(self):
        assert ssl_checker.normalize_target("https://example.com:8443", 9443) == (
            "example.com",
            9443,
        )

    def test_rejects_empty_and_bad_hosts(self):
        with pytest.raises(ValueError):
            ssl_checker.normalize_target("   ")
        with pytest.raises(ValueError):
            ssl_checker.normalize_target("not a valid host!!")
        with pytest.raises(ValueError):
            ssl_checker.normalize_target("example.com", 70000)


class TestSSLChecker:
    def test_healthy_certificate(self):
        now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
        der = _generate_cert_der(
            common_name="healthy.example.com",
            not_before=now - timedelta(days=10),
            not_after=now + timedelta(days=90),
        )
        with patch.object(
            ssl_checker, "fetch_certificate_der", return_value=(der, True, None)
        ):
            res = ssl_checker.check_website_ssl(
                "healthy.example.com", warning_days=30, now=now
            )

        assert res.status == "healthy"
        assert res.days_remaining == 90
        assert res.verified is True
        assert res.last_error is None
        assert "Test CA" in (res.issuer or "")

    def test_expiring_soon_certificate(self):
        now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
        der = _generate_cert_der(
            common_name="soon.example.com",
            not_before=now - timedelta(days=80),
            not_after=now + timedelta(days=12),
        )
        with patch.object(
            ssl_checker, "fetch_certificate_der", return_value=(der, True, None)
        ):
            res = ssl_checker.check_website_ssl(
                "soon.example.com", warning_days=30, now=now
            )

        assert res.status == "expiring"
        assert res.days_remaining == 12
        assert res.verified is True

    def test_expired_certificate_still_extracts_dates(self):
        now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
        der = _generate_cert_der(
            common_name="expired.example.com",
            not_before=now - timedelta(days=100),
            not_after=now - timedelta(days=5),
        )
        with patch.object(
            ssl_checker,
            "fetch_certificate_der",
            return_value=(der, False, "certificate has expired"),
        ):
            res = ssl_checker.check_website_ssl(
                "expired.example.com", warning_days=30, now=now
            )

        assert res.status == "expired"
        assert res.days_remaining == -5
        assert res.verified is False
        assert "expired" in (res.last_error or "").lower()

    def test_unverified_certificate_reports_error_with_dates(self):
        now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
        der = _generate_cert_der(
            common_name="selfsigned.example.com",
            not_before=now - timedelta(days=5),
            not_after=now + timedelta(days=60),
        )
        with patch.object(
            ssl_checker,
            "fetch_certificate_der",
            return_value=(der, False, "self-signed certificate"),
        ):
            res = ssl_checker.check_website_ssl(
                "selfsigned.example.com", warning_days=30, now=now
            )

        assert res.status == "error"
        assert res.days_remaining == 60
        assert res.verified is False
        assert "self-signed" in (res.last_error or "").lower()

    def test_dns_error_handled_gracefully(self):
        with patch.object(
            ssl_checker,
            "fetch_certificate_der",
            side_effect=socket.gaierror("Name or service not known"),
        ):
            res = ssl_checker.check_website_ssl("nonexistent.invalid")

        assert res.status == "error"
        assert res.days_remaining is None
        assert "DNS resolution failed" in (res.last_error or "")


class TestNotifier:
    def test_validate_webhook_url(self):
        assert notifier.validate_webhook_url("") == ""
        assert (
            notifier.validate_webhook_url(
                " https://hooks.slack.com/services/T1/B1/SECRET "
            )
            == "https://hooks.slack.com/services/T1/B1/SECRET"
        )
        with pytest.raises(ValueError):
            notifier.validate_webhook_url("http://hooks.slack.com/services/T1/B1/X")
        with pytest.raises(ValueError):
            notifier.validate_webhook_url("ftp://example.com/hook")

    def test_cooldown_prevents_duplicate_alerts(self):
        now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
        settings = {"alert_cooldown_hours": "24", "alert_on_error": "true"}
        site = {
            "id": 1,
            "name": "Expiring Site",
            "hostname": "soon.example.com",
            "port": 443,
            "status": "expiring",
            "last_alerted_at": (now - timedelta(hours=3)).isoformat(),
        }
        assert notifier.should_send_alert(site, settings, now=now) is False
        assert notifier.should_send_alert(site, settings, force=True, now=now) is True

        # Past cooldown window -> alert again
        site["last_alerted_at"] = (now - timedelta(hours=25)).isoformat()
        assert notifier.should_send_alert(site, settings, now=now) is True


class TestFlaskAPI:
    def test_index_renders_html(self, client):
        resp = client.get("/")
        assert resp.status_code == 200
        assert b"SSL Certificate Tracker" in resp.data
        assert b"Slack Incoming Webhook URL" in resp.data

    def test_website_crud_and_check_flow(self, client):
        mock_res = ssl_checker.SSLCheckResult(
            status="healthy",
            issuer="Let's Encrypt",
            subject="example.com",
            valid_from="2026-05-01T00:00:00+00:00",
            expires_at="2026-08-01T00:00:00+00:00",
            days_remaining=65,
            verified=True,
        )

        with patch.object(
            ssl_checker, "check_website_ssl", return_value=mock_res
        ):
            # Create website
            create_resp = client.post(
                "/api/websites",
                json={
                    "url": "https://example.com/some/page",
                    "name": "Main Site",
                    "warning_days": 20,
                },
            )
            assert create_resp.status_code == 201
            site = create_resp.get_json()["website"]
            assert site["hostname"] == "example.com"
            assert site["port"] == 443
            assert site["name"] == "Main Site"
            assert site["warning_days"] == 20
            assert site["status"] == "healthy"
            assert site["days_remaining"] == 65

            # Duplicate rejected
            dup_resp = client.post(
                "/api/websites", json={"url": "example.com"}
            )
            assert dup_resp.status_code == 409

            # Update website
            update_resp = client.put(
                f"/api/websites/{site['id']}",
                json={"name": "Primary Website", "warning_days": ""},
            )
            assert update_resp.status_code == 200
            updated = update_resp.get_json()["website"]
            assert updated["name"] == "Primary Website"
            assert updated["warning_days"] is None

        # Dashboard returns website + summary
        dash = client.get("/api/dashboard").get_json()
        assert dash["summary"]["total"] == 1
        assert dash["summary"]["healthy"] == 1

        # Delete website
        del_resp = client.delete(f"/api/websites/{site['id']}")
        assert del_resp.status_code == 200
        assert client.get("/api/websites").get_json()["websites"] == []

    def test_slack_webhook_settings_and_alerts(self, client):
        # Reject insecure webhook URL
        bad = client.put(
            "/api/settings",
            json={"slack_webhook_url": "http://hooks.slack.com/services/A/B/C"},
        )
        assert bad.status_code == 400

        # Save valid Slack webhook URL
        webhook_url = "https://hooks.slack.com/services/T123/B456/SECRET789"
        saved = client.put(
            "/api/settings",
            json={
                "slack_webhook_url": webhook_url,
                "warning_days": 14,
                "alert_cooldown_hours": 12,
                "check_interval_minutes": 30,
                "alert_on_error": True,
            },
        )
        assert saved.status_code == 200
        settings = saved.get_json()["settings"]
        assert settings["slack_webhook_url"] == webhook_url
        assert settings["warning_days"] == "14"

        mock_post_resp = MagicMock(status_code=200, text="ok")
        with patch.object(notifier.requests, "post", return_value=mock_post_resp) as mock_post:
            # Test webhook button
            test_resp = client.post("/api/settings/test-webhook", json={})
            assert test_resp.status_code == 200
            assert test_resp.get_json()["sent"] is True
            assert mock_post.call_count == 1
            assert mock_post.call_args.args[0] == webhook_url

            # Add one healthy site and one expiring site
            with patch.object(
                ssl_checker,
                "check_website_ssl",
                side_effect=[
                    ssl_checker.SSLCheckResult(
                        status="healthy", days_remaining=80, verified=True
                    ),
                    ssl_checker.SSLCheckResult(
                        status="expiring",
                        issuer="Let's Encrypt",
                        expires_at="2026-06-10T00:00:00+00:00",
                        days_remaining=9,
                        verified=True,
                    ),
                ],
            ):
                client.post("/api/websites", json={"url": "good.example.com"})
                client.post("/api/websites", json={"url": "expiring.example.com"})

            # Check-all sends alert ONLY for the expiring site
            with patch.object(
                ssl_checker,
                "check_website_ssl",
                side_effect=lambda host, **kw: (
                    ssl_checker.SSLCheckResult(
                        status="expiring",
                        issuer="Let's Encrypt",
                        expires_at="2026-06-10T00:00:00+00:00",
                        days_remaining=9,
                        verified=True,
                    )
                    if host == "expiring.example.com"
                    else ssl_checker.SSLCheckResult(
                        status="healthy", days_remaining=80, verified=True
                    )
                ),
            ):
                check_all = client.post(
                    "/api/check-all", json={"send_alerts": True}
                )
                assert check_all.status_code == 200
                summary = check_all.get_json()
                assert summary["checked"] == 2
                assert summary["alerts_sent"] == 1
                assert summary["alerts_failed"] == 0

                # Second immediate check-all should respect cooldown (0 new alerts)
                check_all_2 = client.post(
                    "/api/check-all", json={"send_alerts": True}
                )
                assert check_all_2.get_json()["alerts_sent"] == 0

        # Verify alert logs were recorded in SQLite
        logs = client.get("/api/alerts").get_json()["alert_logs"]
        assert len(logs) == 2  # 1 test alert + 1 expiring site alert
        assert logs[0]["status"] == "sent"


class TestCLI:
    def test_cli_check_runs_and_returns_status_code(self, db_path: Path):
        database.add_website("ok.example.com", db_path=db_path)
        with patch.object(
            ssl_checker,
            "check_website_ssl",
            return_value=ssl_checker.SSLCheckResult(
                status="healthy", days_remaining=50, verified=True
            ),
        ):
            code = check_cli.main(["--db", str(db_path), "--no-alerts"])
        assert code == 0

        with patch.object(
            ssl_checker,
            "check_website_ssl",
            return_value=ssl_checker.SSLCheckResult(
                status="expiring", days_remaining=5, verified=True
            ),
        ):
            code = check_cli.main(["--db", str(db_path), "--no-alerts"])
        assert code == 1
