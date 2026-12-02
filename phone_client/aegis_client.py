#!/usr/bin/env python3
"""Small stdlib Termux client. Reads AEGIS_PHONE_URL and PHONE_API_TOKEN from env."""

import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import stat
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit


def _load_private_config():
    config_path = Path(
        os.environ.get("AEGIS_PHONE_ENV_FILE", Path.home() / ".config" / "aegis.env")
    )
    if not config_path.is_file():
        return
    if os.name != "nt" and stat.S_IMODE(config_path.stat().st_mode) & 0o077:
        raise RuntimeError(
            "Restrict the Termux config file to your Android user (chmod 600)."
        )
    allowed = {"AEGIS_PHONE_URL", "PHONE_API_TOKEN", "MAX_SCAN_SIZE_MB"}
    for line in config_path.read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition("=")
        if separator and key.strip() in allowed:
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def _base_url():
    _load_private_config()
    base = os.environ.get("AEGIS_PHONE_URL", "").rstrip("/")
    token = os.environ.get("PHONE_API_TOKEN", "")
    try:
        parsed = urlsplit(base)
        address = ipaddress.ip_address(parsed.hostname or "")
    except ValueError:
        raise RuntimeError(
            "AEGIS_PHONE_URL must use the laptop's Tailscale IPv4 address."
        ) from None
    if (
        parsed.scheme != "http"
        or address not in ipaddress.ip_network("100.64.0.0/10")
        or not token
    ):
        raise RuntimeError(
            "Configure AEGIS_PHONE_URL with the laptop's Tailscale IP and PHONE_API_TOKEN."
        )
    return base, token


def _request(path, body=b"", content_type="application/json", timeout=30):
    base, token = _base_url()
    timestamp = str(int(time.time()))
    nonce = secrets.token_urlsafe(18)
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = f"POST\n{path}\n{timestamp}\n{nonce}\n{body_hash}".encode()
    signature = hmac.new(token.encode(), canonical, hashlib.sha256).hexdigest()
    request = urllib.request.Request(
        base + path,
        data=body,
        method="POST",
        headers={
            "Authorization": "Bearer " + token,
            "X-Phone-Timestamp": timestamp,
            "X-Phone-Nonce": nonce,
            "X-Phone-Signature": signature,
            "Content-Type": content_type,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310 - URL host/scheme validated as the owner's Tailscale API in _base_url.
            return response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Aegis API returned HTTP {exc.code}.") from None


def send_text(text):
    body = json.dumps({"text": text}, ensure_ascii=False).encode()
    return _request("/v1/message", body)


def send_link(url):
    body = json.dumps({"url": url}, ensure_ascii=False).encode()
    return _request("/v1/link", body)


def send_notification(package, app, title, text):
    body = json.dumps(
        {"package": package, "app": app, "title": title, "text": text},
        ensure_ascii=False,
    ).encode()
    return _request("/v1/notification", body)


def send_file(path):
    file_path = Path(path).expanduser()
    if not file_path.is_file():
        raise ValueError("Choose a regular file.")
    limit = int(os.environ.get("MAX_SCAN_SIZE_MB", "20")) * 1024 * 1024
    if file_path.stat().st_size > limit:
        raise ValueError("File is larger than MAX_SCAN_SIZE_MB.")
    return _request(
        "/v1/file", file_path.read_bytes(), "application/octet-stream", timeout=120
    )


def ping_status():
    base, token = _base_url()
    timestamp, nonce = str(int(time.time())), secrets.token_urlsafe(18)
    digest = hashlib.sha256(b"").hexdigest()
    canonical = f"GET\n/v1/status\n{timestamp}\n{nonce}\n{digest}".encode()
    signature = hmac.new(token.encode(), canonical, hashlib.sha256).hexdigest()
    request = urllib.request.Request(
        base + "/v1/status",
        method="GET",
        headers={
            "Authorization": "Bearer " + token,
            "X-Phone-Timestamp": timestamp,
            "X-Phone-Nonce": nonce,
            "X-Phone-Signature": signature,
        },
    )
    with urllib.request.urlopen(request, timeout=15) as response:  # nosec B310 - URL host/scheme validated as the owner's Tailscale API in _base_url.
        return response.read().decode("utf-8", "replace")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        raise SystemExit(
            "Usage: aegis_client.py ping | text MESSAGE | link URL | file PATH | notification PACKAGE APP TITLE TEXT"
        )
    command, *args = argv
    if command == "ping" and not args:
        print(ping_status())
    elif command == "text" and args:
        print(send_text(" ".join(args)))
    elif command == "link" and len(args) == 1:
        print(send_link(args[0]))
    elif command == "file" and len(args) == 1:
        print(send_file(args[0]))
    elif command == "notification" and len(args) == 4:
        print(send_notification(*args))
    else:
        raise SystemExit(
            "Usage: aegis_client.py ping | text MESSAGE | link URL | file PATH | notification PACKAGE APP TITLE TEXT"
        )


if __name__ == "__main__":
    main()
