"""SSL/TLS certificate inspection and hostname normalization utilities."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re
import socket
import ssl
from typing import Any
from urllib.parse import urlparse

from cryptography import x509
from cryptography.x509.oid import NameOID

try:
    import certifi
except ImportError:  # pragma: no cover
    certifi = None

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)
IPV4_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")


@dataclass
class SSLCheckResult:
    """Structured result from inspecting a remote host's SSL certificate."""

    status: str  # healthy | expiring | expired | error
    issuer: str | None = None
    subject: str | None = None
    valid_from: str | None = None
    expires_at: str | None = None
    days_remaining: int | None = None
    verified: bool | None = None
    last_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "issuer": self.issuer,
            "subject": self.subject,
            "valid_from": self.valid_from,
            "expires_at": self.expires_at,
            "days_remaining": self.days_remaining,
            "verified": self.verified,
            "last_error": self.last_error,
        }


def normalize_target(
    raw_input: str, explicit_port: int | None = None
) -> tuple[str, int]:
    """Normalize a URL or host[:port] string into (hostname, port)."""
    if not raw_input or not raw_input.strip():
        raise ValueError("Website URL or hostname is required.")

    cleaned = raw_input.strip()
    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ValueError("Could not extract a valid hostname from input.")

    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid port number in URL.") from exc

    port = explicit_port if explicit_port is not None else (parsed_port or 443)
    if not isinstance(port, int) or port < 1 or port > 65535:
        raise ValueError("Port must be an integer between 1 and 65535.")

    # Validate hostname / IP
    if IPV4_RE.match(hostname):
        parts = [int(p) for p in hostname.split(".")]
        if any(p > 255 for p in parts):
            raise ValueError(f"Invalid IPv4 address: {hostname}")
    elif ":" in hostname:
        # Basic IPv6 validation via socket.inet_pton
        try:
            socket.inet_pton(socket.AF_INET6, hostname)
        except OSError as exc:
            raise ValueError(f"Invalid IPv6 address: {hostname}") from exc
    else:
        try:
            ascii_host = hostname.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError(f"Invalid hostname: {hostname}") from exc
        if not HOSTNAME_RE.match(ascii_host):
            raise ValueError(f"Invalid hostname format: {hostname}")
        hostname = ascii_host

    return hostname, port


def _extract_name_label(name: x509.Name) -> str:
    """Return a clean human-readable label for an X.509 Issuer or Subject."""
    cn_attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    org_attrs = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)

    cn = str(cn_attrs[0].value) if cn_attrs else ""
    org = str(org_attrs[0].value) if org_attrs else ""

    if org and cn and org.lower() not in cn.lower():
        return f"{org} ({cn})"
    return cn or org or name.rfc4514_string()


def parse_certificate_der(der_bytes: bytes) -> dict[str, Any]:
    """Parse DER-encoded X.509 certificate bytes into metadata fields."""
    cert = x509.load_der_x509_certificate(der_bytes)
    valid_from = cert.not_valid_before_utc.replace(microsecond=0)
    expires_at = cert.not_valid_after_utc.replace(microsecond=0)

    subject = _extract_name_label(cert.subject)
    if not subject:
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            dns_names = san.value.get_values_for_type(x509.DNSName)
            if dns_names:
                subject = dns_names[0]
        except x509.ExtensionNotFound:
            pass

    issuer = _extract_name_label(cert.issuer)
    return {
        "issuer": issuer,
        "subject": subject or None,
        "valid_from": valid_from,
        "expires_at": expires_at,
    }


def _create_verified_context() -> ssl.SSLContext:
    if certifi is not None:
        return ssl.create_default_context(cafile=certifi.where())
    return ssl.create_default_context()


def fetch_certificate_der(
    hostname: str, port: int = 443, timeout: float = 8.0
) -> tuple[bytes, bool, str | None]:
    """Fetch peer DER certificate, trying verified TLS first then unverified fallback.

    Returns:
        (der_bytes, verified, verification_error_message)
    """
    verified_ctx = _create_verified_context()
    verification_error: str | None = None

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with verified_ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                der = ssock.getpeercert(binary_form=True)
                if not der:
                    raise ssl.SSLError("Remote server returned no SSL certificate.")
                return der, True, None
    except ssl.SSLCertVerificationError as exc:
        verification_error = exc.verify_message or str(exc)

    # Verification failed (e.g., expired cert, self-signed, hostname mismatch).
    # Reconnect without verification so we can still inspect certificate dates.
    unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    unverified_ctx.check_hostname = False
    unverified_ctx.verify_mode = ssl.CERT_NONE

    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with unverified_ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
            der = ssock.getpeercert(binary_form=True)
            if not der:
                raise ssl.SSLError("Remote server returned no SSL certificate.")
            return der, False, verification_error


def check_website_ssl(
    hostname: str,
    port: int = 443,
    warning_days: int = 30,
    timeout: float = 8.0,
    now: datetime | None = None,
) -> SSLCheckResult:
    """Inspect a host's SSL certificate and classify its expiry status."""
    current_time = now or datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)

    try:
        der_bytes, verified, verification_error = fetch_certificate_der(
            hostname, port=port, timeout=timeout
        )
        info = parse_certificate_der(der_bytes)
    except socket.gaierror:
        return SSLCheckResult(
            status="error",
            verified=False,
            last_error=f"DNS resolution failed for '{hostname}'.",
        )
    except TimeoutError:
        return SSLCheckResult(
            status="error",
            verified=False,
            last_error=f"Connection to {hostname}:{port} timed out after {timeout:.0f}s.",
        )
    except ConnectionRefusedError:
        return SSLCheckResult(
            status="error",
            verified=False,
            last_error=f"Connection refused by {hostname}:{port}.",
        )
    except ssl.SSLError as exc:
        return SSLCheckResult(
            status="error",
            verified=False,
            last_error=f"SSL/TLS handshake error: {exc}",
        )
    except OSError as exc:
        return SSLCheckResult(
            status="error",
            verified=False,
            last_error=f"Network error: {exc}",
        )
    except Exception as exc:  # pragma: no cover
        return SSLCheckResult(
            status="error",
            verified=False,
            last_error=f"Unexpected certificate check error: {exc}",
        )

    valid_from: datetime = info["valid_from"]
    expires_at: datetime = info["expires_at"]
    delta = expires_at - current_time
    days_remaining = delta.days

    if expires_at <= current_time:
        status = "expired"
        last_error = verification_error or "SSL certificate has expired."
    elif not verified:
        status = "error"
        last_error = (
            f"Certificate verification failed: {verification_error}"
            if verification_error
            else "Certificate verification failed."
        )
    elif days_remaining <= warning_days:
        status = "expiring"
        last_error = None
    else:
        status = "healthy"
        last_error = None

    return SSLCheckResult(
        status=status,
        issuer=info["issuer"],
        subject=info["subject"],
        valid_from=valid_from.isoformat(),
        expires_at=expires_at.isoformat(),
        days_remaining=days_remaining,
        verified=verified,
        last_error=last_error,
    )
