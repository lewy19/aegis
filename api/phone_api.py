"""Authenticated API for the user's own phone over a Tailscale IPv4 address."""

import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from aegis.monitor.findings import FindingsStore
from aegis.tools import filescan, urlscan
from aegis.tools.notifications import accept_notification


def validate_bind_address(address):
    """Only bind to a Tailscale IPv4 address, never a wildcard/public IP."""
    try:
        parsed = ipaddress.ip_address(address)
    except (ValueError, TypeError) as exc:
        raise ValueError(
            "PHONE_API_BIND must be this device's Tailscale IPv4 address."
        ) from exc
    if parsed.version != 4 or parsed not in ipaddress.ip_network("100.64.0.0/10"):
        raise ValueError(
            "Phone API may bind only to a Tailscale 100.64.0.0/10 address."
        )
    return str(parsed)


def signature_for(token, method, path, timestamp, nonce, body):
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = f"{method.upper()}\n{path}\n{timestamp}\n{nonce}\n{body_hash}".encode()
    return hmac.new(token.encode(), canonical, hashlib.sha256).hexdigest()


class RequestAuth:
    def __init__(self, db_path, token, rate_limit=30, clock=time.time, action_db=None):
        if not token or len(token) < 40:
            raise ValueError(
                "PHONE_API_TOKEN must be a random token of at least 40 characters."
            )
        self.db_path, self.token, self.rate_limit, self.clock = (
            db_path,
            token,
            rate_limit,
            clock,
        )
        self.action_db = action_db
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(db_path)) as db:
            with db:
                db.execute(
                    "CREATE TABLE IF NOT EXISTS api_nonces(nonce TEXT PRIMARY KEY, at INTEGER NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS api_requests(at INTEGER NOT NULL, client TEXT NOT NULL, path TEXT NOT NULL, outcome TEXT NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS api_rate(client TEXT NOT NULL, at INTEGER NOT NULL)"
                )

    def _log(self, client, path, outcome):
        client_hash = hashlib.sha256(client.encode()).hexdigest()[:16]
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                db.execute(
                    "INSERT INTO api_requests(at,client,path,outcome) VALUES(?,?,?,?)",
                    (int(self.clock()), client_hash, path[:120], outcome[:40]),
                )
        if self.action_db:
            from aegis.safety.action_log import ActionLog

            ActionLog(self.action_db).record(
                "phone_api_request",
                {"client_hash": client_hash, "path": path[:120]},
                outcome[:40],
            )

    def log_rejected(self, client, path, outcome):
        self._log(client, path, outcome)

    def verify(self, method, path, body, headers, client="unknown"):
        now = int(self.clock())
        try:
            timestamp = int(headers.get("x-phone-timestamp", ""))
            nonce = headers.get("x-phone-nonce", "")
            supplied = headers.get("x-phone-signature", "")
            authorization = headers.get("authorization", "")
            if not hmac.compare_digest(
                authorization.encode("utf-8"), ("Bearer " + self.token).encode("utf-8")
            ):
                raise ValueError("unauthorized")
            if abs(now - timestamp) > 60 or not nonce or len(nonce) > 128:
                raise ValueError("stale")
            expected = signature_for(
                self.token, method, path, str(timestamp), nonce, body
            )
            if not hmac.compare_digest(
                supplied.encode("utf-8"), expected.encode("utf-8")
            ):
                raise ValueError("signature")
            with closing(
                sqlite3.connect(self.db_path, isolation_level="IMMEDIATE")
            ) as db:
                with db:
                    db.execute("DELETE FROM api_nonces WHERE at<?", (now - 120,))
                    db.execute("DELETE FROM api_rate WHERE at<?", (now - 60,))
                    client_hash = hashlib.sha256(client.encode()).hexdigest()[:16]
                    count = db.execute(
                        "SELECT count(*) FROM api_rate WHERE client=? AND at>=?",
                        (client_hash, now - 60),
                    ).fetchone()[0]
                    if count >= self.rate_limit:
                        raise ValueError("rate")
                    db.execute(
                        "INSERT INTO api_nonces(nonce,at) VALUES(?,?)", (nonce, now)
                    )
                    db.execute(
                        "INSERT INTO api_rate(client,at) VALUES(?,?)",
                        (client_hash, now),
                    )
            self._log(client, path, "accepted")
            return True
        except sqlite3.IntegrityError:
            self._log(client, path, "replay")
            return False
        except ValueError as exc:
            self._log(client, path, str(exc))
            return False


def create_app(
    agent=None, token=None, db_path=None, notifications_enabled=None, allowlist=None
):
    enabled = (
        os.getenv("NOTIFICATIONS_ENABLED", "false").lower() == "true"
        if notifications_enabled is None
        else notifications_enabled
    )
    api_db = db_path or os.getenv("PHONE_API_DB", "data/phone_api.db")
    auth = RequestAuth(
        api_db,
        token or os.getenv("PHONE_API_TOKEN", ""),
        int(os.getenv("PHONE_API_RATE_PER_MINUTE", "30")),
        action_db=os.getenv("AEGIS_DB", "aegis.db"),
    )
    app = FastAPI(
        title="Aegis private phone API", docs_url=None, redoc_url=None, openapi_url=None
    )
    app.state.auth = auth
    app.state.enabled = enabled
    app.state.allowlist = allowlist

    async def authenticate(request):
        maximum = (
            max(1, int(os.getenv("MAX_SCAN_SIZE_MB", "20"))) * 1024 * 1024 + 4096
            if request.url.path == "/v1/file"
            else 65536
        )
        client = request.client.host if request.client else "unknown"
        try:
            length = int(request.headers.get("content-length", "0"))
        except ValueError:
            auth.log_rejected(client, request.url.path, "invalid_length")
            raise HTTPException(400, "Invalid content length.")
        if length > maximum:
            auth.log_rejected(client, request.url.path, "too_large")
            raise HTTPException(413, "Request exceeds the configured size limit.")
        chunks, size = [], 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > maximum:
                auth.log_rejected(client, request.url.path, "too_large")
                raise HTTPException(413, "Request exceeds the configured size limit.")
            chunks.append(chunk)
        body = b"".join(chunks)
        if not auth.verify(
            request.method, request.url.path, body, request.headers, client
        ):
            raise HTTPException(
                401, "Phone API authentication failed or rate limit exceeded."
            )
        if agent is not None and getattr(agent, "stopped", False):
            raise HTTPException(503, "Aegis is stopped.")
        return body

    @app.get("/v1/status")
    async def status(request: Request):
        await authenticate(request)
        return {"status": "running", "monitoring": FindingsStore().state()}

    @app.post("/v1/message")
    async def message(request: Request):
        body = await authenticate(request)
        try:
            text = json.loads(body).get("text", "")
        except (ValueError, AttributeError):
            raise HTTPException(400, "Expected JSON text.")
        if not isinstance(text, str) or not text.strip() or len(text) > 8000:
            raise HTTPException(400, "Text must contain 1 to 8000 characters.")
        if agent is None:
            raise HTTPException(503, "Agent is not configured.")
        # Agent actions still use its existing Telegram approval gate.
        result = await asyncio.to_thread(agent.run, text)
        return {"response": result[:8000]}

    @app.post("/v1/link")
    async def link(request: Request):
        body = await authenticate(request)
        try:
            url = json.loads(body).get("url", "")
        except (ValueError, AttributeError):
            raise HTTPException(400, "Expected JSON URL.")
        if not isinstance(url, str) or len(url) > 2048:
            raise HTTPException(400, "Invalid URL.")
        try:
            result = await asyncio.to_thread(urlscan.scan_url, url)
        except ValueError as exc:
            raise HTTPException(400, str(exc)[:200])
        return JSONResponse(result)

    @app.post("/v1/file")
    async def file_upload(request: Request):
        content = await authenticate(request)
        limit = max(1, int(os.getenv("MAX_SCAN_SIZE_MB", "20"))) * 1024 * 1024
        path = filescan.create_quarantine_path()
        try:
            if len(content) > limit:
                raise HTTPException(413, "File exceeds configured scan size.")
            path.write_bytes(content)
            result = await asyncio.to_thread(filescan.scan_file, str(path))
            return JSONResponse(result)
        finally:
            path.unlink(missing_ok=True)

    @app.post("/v1/notification")
    async def notification(request: Request):
        body = await authenticate(request)
        if not app.state.enabled:
            raise HTTPException(404, "Notification forwarding is disabled.")
        try:
            data = json.loads(body)
        except ValueError:
            raise HTTPException(400, "Expected JSON notification.")
        if not isinstance(data, dict):
            raise HTTPException(400, "Expected a notification object.")
        result = accept_notification(
            data.get("package", ""),
            data.get("app", ""),
            data.get("title", ""),
            data.get("text", ""),
            allowlist=app.state.allowlist,
        )
        return {"accepted": bool(result), "reason": "stored" if result else "filtered"}

    return app
