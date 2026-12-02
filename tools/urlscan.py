"""URL reputation checks. The supplied URL is never fetched from the host."""

import hashlib
import ipaddress
from difflib import SequenceMatcher
from urllib.parse import urlsplit, urlunsplit

from aegis.tools import vt_client
from aegis.tools.filescan import verdict_text
from aegis.safety.action_log import ActionLog
import os

BRANDS = ("google", "microsoft", "apple", "amazon", "paypal", "facebook", "github")
SUSPICIOUS_TLDS = {
    "zip",
    "mov",
    "click",
    "top",
    "xyz",
    "work",
    "country",
    "gq",
    "tk",
    "ml",
    "cf",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly", "goo.gl"}


def normalize_url(url):
    if not isinstance(url, str) or len(url) > 2048:
        raise ValueError("URL is missing or too long.")
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs can be checked.")
    if parts.username or parts.password:
        raise ValueError("URLs containing user credentials are rejected.")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise ValueError("URL must include a host.")
    if host == "localhost" or host.endswith((".localhost", ".local")):
        raise ValueError("Local hostnames are blocked.")
    try:
        address = ipaddress.ip_address(host)
        if not address.is_global:
            raise ValueError("Private, local, and non-public IP addresses are blocked.")
        host = address.compressed
    except ValueError as exc:
        if str(exc).startswith("Private,"):
            raise
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError as error:
            raise ValueError("Invalid internationalized domain name.") from error
    port = parts.port
    netloc = f"[{host}]" if ":" in host else host
    if port and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        netloc += f":{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def _domain_checks(host):
    labels = host.split(".")
    tld = labels[-1] if labels else ""
    flags = []
    try:
        ipaddress.ip_address(host)
        flags.append("URL uses a public IP address")
    except ValueError:
        pass
    if tld in SUSPICIOUS_TLDS:
        flags.append(f"uncommon high-risk TLD: .{tld}")
    if host.startswith("xn--") or any(label.startswith("xn--") for label in labels):
        flags.append("punycode domain; inspect for homograph characters")
    # Compare the registrable-looking label with a small, explicit brand list.
    sample = labels[-2] if len(labels) > 1 else host
    for brand in BRANDS:
        ratio = SequenceMatcher(None, sample, brand).ratio()
        if 0.72 <= ratio < 1 and abs(len(sample) - len(brand)) <= 2:
            flags.append(f"domain resembles {brand}")
            break
    if host in SHORTENERS:
        flags.append("URL shortener; destination not expanded")
    return flags


def scan_url(url):
    try:
        normalized = normalize_url(url)
    except ValueError:
        ActionLog(__import__("os").getenv("AEGIS_DB", "aegis.db")).record_scan(
            "scan_url", hashlib.sha256(str(url).encode()).hexdigest(), "suspicious"
        )
        raise
    host = urlsplit(normalized).hostname or ""
    report = vt_client.report_summary(vt_client.url_report(normalized))
    flags = _domain_checks(host)
    age_days = None
    domain_payload = vt_client.domain_report(host) if report["available"] else None
    if domain_payload:
        created = (
            domain_payload.get("data", {}).get("attributes", {}).get("creation_date")
        )
        if created:
            import time

            age_days = max(0, int(time.time() - int(created)) // 86400)
            if age_days < 30:
                flags.append("domain registered less than 30 days ago")
    verdict = (
        "malicious"
        if report["malicious"]
        else (
            "suspicious"
            if report["suspicious"] or flags
            else ("clean" if report["available"] else "unknown")
        )
    )
    url_hash = hashlib.sha256(normalized.encode()).hexdigest()
    result = {
        "verdict": verdict,
        "summary": verdict_text(verdict),
        "url_sha256": url_hash,
        "domain": host,
        "local_flags": flags,
        "domain_age_days": age_days,
        "virustotal": report,
        "note": "Aegis did not visit the URL. URL reputation can be incomplete or outdated.",
    }
    ActionLog(os.getenv("AEGIS_DB", "aegis.db")).record_scan(
        "scan_url", url_hash, verdict
    )
    return result
