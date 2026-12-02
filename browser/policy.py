"""Fail-closed URL and domain policy for browser navigation."""

from __future__ import annotations

import ipaddress
import re
import socket
from pathlib import Path
from urllib.parse import urlsplit

import yaml

DEFAULT_BLOCKED = (
    "paypal.com",
    "bankofamerica.com",
    "chase.com",
    "wellsfargo.com",
    "citi.com",
    "hsbc.com",
    "barclays.com",
    "santander.com",
    "mpesa.com",
    "safaricom.co.ke",
    "binance.com",
    "coinbase.com",
    "metamask.io",
)


def load_policy(env=None, config_path=None):
    import os

    env = env or os.environ
    raw = env.get("BROWSER_ALLOWED_DOMAINS", "")
    allowed = {_domain(x.strip().lstrip(".")) for x in raw.split(",") if x.strip()}
    default_path = str(
        Path(__file__).resolve().parents[1] / "config" / "browser_blocklist.yaml"
    )
    path = Path(config_path or env.get("BROWSER_BLOCKLIST_FILE") or default_path)
    if not path.is_file():
        raise RuntimeError("Browser blocklist is unavailable; browser start refused.")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        entries = data.get("blocked_domains", [])
        if not isinstance(entries, list) or any(
            not isinstance(x, str) for x in entries
        ):
            raise ValueError("Invalid blocked_domains list")
        blocked = set(DEFAULT_BLOCKED) | {
            _domain(x.lower().lstrip(".")) for x in entries
        }
    except Exception as exc:
        raise RuntimeError(
            "Browser blocklist could not be loaded; browser start refused."
        ) from exc
    if not allowed:
        raise RuntimeError(
            "BROWSER_ALLOWED_DOMAINS must contain at least one approved domain."
        )
    return allowed, blocked


def _domain(value):
    try:
        normalized = value.rstrip(".").encode("idna").decode("ascii").lower()
    except (UnicodeError, AttributeError) as exc:
        raise ValueError(
            "Browser domain configuration contains an invalid domain."
        ) from exc
    try:
        ipaddress.ip_address(normalized)
        return normalized
    except ValueError:
        pass
    if (
        len(normalized) > 253
        or not normalized
        or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in normalized.split(".")
        )
    ):
        raise ValueError("Browser domain configuration contains an invalid domain.")
    return normalized


def validate_url(url, allowed, blocked, resolve=True):
    if not isinstance(url, str) or len(url) > 2048:
        raise ValueError("URL missing or too long.")
    parts = urlsplit(url.strip())
    if (
        parts.scheme.lower() not in {"http", "https"}
        or not parts.hostname
        or parts.username
        or parts.password
    ):
        raise ValueError("Only credential-free HTTP(S) URLs are allowed.")
    host = parts.hostname.rstrip(".").lower()
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Invalid domain name.") from exc
    if host == "localhost" or host.endswith(
        (".localhost", ".local", ".internal", ".test")
    ):
        raise ValueError("Local and internal hosts are blocked.")
    if any(host == domain or host.endswith("." + domain) for domain in blocked):
        raise ValueError("This domain is blocked by Aegis browser policy.")
    if not any(host == domain or host.endswith("." + domain) for domain in allowed):
        raise ValueError("Domain is not in BROWSER_ALLOWED_DOMAINS.")
    port = parts.port
    if port and (
        (parts.scheme.lower() == "http" and port != 80)
        or (parts.scheme.lower() == "https" and port != 443)
    ):
        raise ValueError("Only standard HTTP and HTTPS ports are allowed.")
    addresses = []
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        if resolve:
            try:
                addresses = [
                    ipaddress.ip_address(item[4][0])
                    for item in socket.getaddrinfo(
                        host,
                        parts.port or (443 if parts.scheme == "https" else 80),
                        type=socket.SOCK_STREAM,
                    )
                ]
            except OSError as exc:
                raise ValueError(
                    "Domain DNS could not be checked; navigation refused."
                ) from exc
    if resolve and not addresses:
        raise ValueError("Domain did not resolve; navigation refused.")
    if any(not addr.is_global for addr in addresses):
        raise ValueError("Private, loopback, link-local, and metadata IPs are blocked.")
    return parts._replace(
        netloc=host
        + (
            (":" + str(parts.port))
            if parts.port and parts.port not in (80, 443)
            else ""
        )
    ).geturl()


def safe_log_url(url):
    p = urlsplit(url)
    return p._replace(query="", fragment="").geturl()
