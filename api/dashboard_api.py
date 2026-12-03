"""Private, single-user dashboard API. The runtime remains the source of truth."""

import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import sqlite3
import time
from contextlib import closing
from datetime import datetime
from pathlib import Path
import asyncio

from fastapi import FastAPI, HTTPException, Request, Response
from aegis.core.home.state_machine import HomeController, Mode
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse

from aegis.core.sanitize import redact_secrets
from aegis.monitor.findings import FindingsStore
from aegis.safety.action_log import ActionLog
from aegis.safety.approval import _expiry_seconds

try:
    from argon2 import PasswordHasher
    from argon2.exceptions import VerifyMismatchError, InvalidHashError
except ImportError:  # A clear startup failure is better than a weaker password hash.
    PasswordHasher = None
    VerifyMismatchError = InvalidHashError = Exception


def validate_dashboard_bind(address, allow_public=False):
    """Reject wildcard and public binds unless explicitly opted into with a warning."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError as exc:
        raise ValueError(
            "DASHBOARD_BIND must be a literal localhost or Tailscale IP."
        ) from exc
    if parsed.is_loopback:
        return str(parsed)
    if parsed.version == 4 and parsed in ipaddress.ip_network("100.64.0.0/10"):
        return str(parsed)
    if not allow_public:
        raise ValueError(
            "Dashboard public binding refused. Use localhost/Tailscale or set DASHBOARD_ALLOW_PUBLIC=true."
        )
    print("WARNING: Aegis dashboard is bound to a public interface.", flush=True)
    return str(parsed)


class DashboardAuth:
    def __init__(
        self,
        db_path,
        password_hash=None,
        totp_secret="",
        totp_enabled=False,
        clock=time.time,
        secure_cookie=True,
    ):
        if PasswordHasher is None:
            raise RuntimeError("Install argon2-cffi to use the dashboard.")
        self.db_path, self.clock, self.secure_cookie = db_path, clock, secure_cookie
        self.hasher = PasswordHasher()
        self.totp_secret, self.totp_enabled = totp_secret, bool(totp_enabled)
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(db_path)) as db:
            with db:
                db.execute(
                    "CREATE TABLE IF NOT EXISTS dashboard_config(key TEXT PRIMARY KEY,value TEXT NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS dashboard_sessions(id_hash TEXT PRIMARY KEY,csrf TEXT NOT NULL,expires INTEGER NOT NULL,reauth_until INTEGER NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS dashboard_failures(client TEXT PRIMARY KEY,count INTEGER NOT NULL,blocked_until INTEGER NOT NULL)"
                )
                db.execute(
                    "INSERT OR IGNORE INTO dashboard_config(key,value) VALUES('password_hash',?)",
                    (password_hash or "",),
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS dashboard_rate(client TEXT NOT NULL,at INTEGER NOT NULL)"
                )

    def configured(self):
        with closing(sqlite3.connect(self.db_path)) as db:
            row = db.execute(
                "SELECT value FROM dashboard_config WHERE key='password_hash'"
            ).fetchone()
        return bool(row and row[0])

    def set_password(self, password):
        if len(password) < 14:
            raise ValueError("Dashboard password must be at least 14 characters.")
        encoded = self.hasher.hash(password)
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                db.execute(
                    "INSERT OR REPLACE INTO dashboard_config(key,value) VALUES('password_hash',?)",
                    (encoded,),
                )

    def rate(self, client, limit=60):
        now = int(self.clock())
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                db.execute("DELETE FROM dashboard_rate WHERE at<?", (now - 60,))
                count = db.execute(
                    "SELECT count(*) FROM dashboard_rate WHERE client=? AND at>?",
                    (client, now - 60),
                ).fetchone()[0]
                if count >= limit:
                    return False
                db.execute(
                    "INSERT INTO dashboard_rate(client,at) VALUES(?,?)", (client, now)
                )
        return True

    def check_password(self, password, code=""):
        with closing(sqlite3.connect(self.db_path)) as db:
            row = db.execute(
                "SELECT value FROM dashboard_config WHERE key='password_hash'"
            ).fetchone()
        if not row or not row[0]:
            return False
        try:
            valid = self.hasher.verify(row[0], password)
        except (VerifyMismatchError, InvalidHashError, ValueError):
            valid = False
        if valid and self.totp_enabled:
            if not code:
                return False
            try:
                import pyotp

                valid = pyotp.TOTP(self.totp_secret).verify(code, valid_window=1)
            except (ImportError, TypeError, ValueError):
                valid = False
        return bool(valid)

    def failed(self, client):
        now = int(self.clock())
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                row = db.execute(
                    "SELECT count FROM dashboard_failures WHERE client=?", (client,)
                ).fetchone()
                count = (row[0] if row else 0) + 1
                delay = min(3600, 2 ** min(count, 10)) if count >= 3 else 0
                db.execute(
                    "INSERT OR REPLACE INTO dashboard_failures(client,count,blocked_until) VALUES(?,?,?)",
                    (client, count, now + delay),
                )

    def blocked(self, client):
        with closing(sqlite3.connect(self.db_path)) as db:
            row = db.execute(
                "SELECT blocked_until FROM dashboard_failures WHERE client=?", (client,)
            ).fetchone()
        return bool(row and row[0] > int(self.clock()))

    def session(self):
        sid = secrets.token_urlsafe(40)
        csrf = secrets.token_urlsafe(32)
        expires = int(self.clock()) + 3600
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                db.execute(
                    "INSERT INTO dashboard_sessions(id_hash,csrf,expires,reauth_until) VALUES(?,?,?,0)",
                    (hashlib.sha256(sid.encode()).hexdigest(), csrf, expires),
                )
        return sid, csrf, expires

    def get_session(self, sid):
        if not sid:
            return None
        digest = hashlib.sha256(sid.encode()).hexdigest()
        with closing(sqlite3.connect(self.db_path)) as db:
            row = db.execute(
                "SELECT id_hash,csrf,expires,reauth_until FROM dashboard_sessions WHERE id_hash=?",
                (digest,),
            ).fetchone()
        if not row or row[2] <= int(self.clock()):
            return None
        return {"id": row[0], "csrf": row[1], "expires": row[2], "reauth_until": row[3]}

    def logout(self, sid):
        if sid:
            digest = hashlib.sha256(sid.encode()).hexdigest()
            with closing(sqlite3.connect(self.db_path)) as db:
                with db:
                    db.execute(
                        "DELETE FROM dashboard_sessions WHERE id_hash=?", (digest,)
                    )

    def reauthenticated(self, sid):
        digest = hashlib.sha256(sid.encode()).hexdigest()
        until = int(self.clock()) + 300
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                db.execute(
                    "UPDATE dashboard_sessions SET reauth_until=? WHERE id_hash=?",
                    (until, digest),
                )
        return until


def create_app(
    agent=None,
    approval_gate=None,
    action_log=None,
    token_limiter=None,
    db_path=None,
    findings_store=None,
    stop_components=None,
    resume_components=None,
    rotate_phone_token=None,
    origin=None,
    secure_cookie=True,
    browser_controller=None,
    model_router=None,
    home_controller: HomeController | None = None,
):
    state_db = db_path or os.getenv("AEGIS_DB", "aegis.db")
    store = findings_store or FindingsStore()
    log = action_log or ActionLog(state_db)
    origin = origin or os.getenv("DASHBOARD_ORIGIN", "http://localhost:3000")
    auth = DashboardAuth(
        state_db,
        totp_secret=os.getenv("DASHBOARD_TOTP_SECRET", ""),
        totp_enabled=os.getenv("DASHBOARD_TOTP_ENABLED", "false").lower() == "true",
        secure_cookie=secure_cookie,
    )
    dev = os.getenv("AEGIS_DEV", "false").lower() == "true"
    app = FastAPI(
        title="Aegis Dashboard API",
        docs_url="/docs" if dev else None,
        redoc_url="/redoc" if dev else None,
        openapi_url="/openapi.json" if dev else None,
    )
    app.state.auth = auth
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[origin],
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-CSRF-Token"],
    )
    stopped = {"value": False}
    email_cache = {"at": 0, "items": []}
    memory = getattr(agent, "memory_store", None)

    @app.middleware("http")
    async def security(request, call_next):
        client = request.client.host if request.client else "unknown"
        if (
            request.headers.get("content-length", "0").isdigit()
            and int(request.headers.get("content-length", "0")) > 1024 * 1024
        ):
            response = JSONResponse({"detail": "Request too large."}, status_code=413)
        elif not auth.rate(hashlib.sha256(client.encode()).hexdigest()[:24]):
            response = JSONResponse({"detail": "Rate limit exceeded."}, status_code=429)
        else:
            response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        response.headers["Cache-Control"] = "no-store"
        if response.headers.get("content-type", "").startswith("text/event-stream"):
            return response
        body = b"".join([chunk async for chunk in response.body_iterator])
        for secret in (
            os.getenv(key, "")
            for key in (
                "ANTHROPIC_API_KEY",
                "TELEGRAM_BOT_TOKEN",
                "PHONE_API_TOKEN",
                "VT_API_KEY",
                "GOOGLE_CLIENT_SECRET",
                "GOOGLE_REFRESH_TOKEN",
            )
        ):
            if len(secret) >= 8:
                body = body.replace(secret.encode(), b"[redacted]")
        headers = dict(response.headers)
        headers.pop("content-length", None)
        from starlette.responses import Response as StarletteResponse

        return StarletteResponse(
            body,
            status_code=response.status_code,
            headers=headers,
            media_type=response.media_type,
            background=response.background,
        )

    def sid(request):
        return request.cookies.get("aegis_session")

    def require_session(request, csrf=False, reauth=False):
        session = auth.get_session(sid(request))
        if not session:
            raise HTTPException(401, "Login required.")
        if csrf and not hmac.compare_digest(
            request.headers.get("x-csrf-token", ""), session["csrf"]
        ):
            raise HTTPException(403, "CSRF validation failed.")
        if reauth and session["reauth_until"] < int(auth.clock()):
            raise HTTPException(403, "Re-authentication required.")
        return session

    def audit(session, name, args, result):
        safe = dict(args)
        safe["session_id"] = session["id"][:16]
        log.record("dashboard:" + name, safe, result)

    @app.get("/api/memories")
    async def memories(
        request: Request,
        q: str = "",
        kind: str = "",
        source: str = "",
        history: bool = False,
    ):
        require_session(request)
        if not memory:
            raise HTTPException(503, "Memory is unavailable.")
        rows = await asyncio.to_thread(
            memory.list, kind or None, source or None, history, q or None
        )
        return {"items": rows, "off": memory.is_off()}

    @app.post("/api/memories/edit")
    async def memory_edit(request: Request):
        session = require_session(request, csrf=True)
        data = await request.json()
        if not memory:
            raise HTTPException(503, "Memory is unavailable.")
        result = await asyncio.to_thread(
            memory.edit, int(data.get("id", 0)), str(data.get("text", ""))
        )
        audit(
            session,
            "memory_edit",
            {"memory_id": data.get("id")},
            "updated" if result.get("ok") else "blocked",
        )
        if not result.get("ok"):
            raise HTTPException(400, "Memory update was refused by the privacy filter.")
        return result

    @app.post("/api/memories/delete")
    async def memory_delete(request: Request):
        session = require_session(request, csrf=True)
        data = await request.json()
        if not memory:
            raise HTTPException(503, "Memory is unavailable.")
        ok = await asyncio.to_thread(memory.delete, int(data.get("id", 0)))
        audit(
            session,
            "memory_delete",
            {"memory_id": data.get("id")},
            "deleted" if ok else "not found",
        )
        return {"deleted": ok}

    @app.post("/api/memories/pin")
    async def memory_pin(request: Request):
        session = require_session(request, csrf=True)
        data = await request.json()
        if not memory:
            raise HTTPException(503, "Memory is unavailable.")
        ok = await asyncio.to_thread(
            memory.pin, int(data.get("id", 0)), bool(data.get("pinned", True))
        )
        audit(
            session,
            "memory_pin",
            {"memory_id": data.get("id")},
            "updated" if ok else "not found",
        )
        return {"updated": ok}

    @app.post("/api/memories/review")
    async def memory_review(request: Request):
        session = require_session(request, csrf=True)
        data = await request.json()
        if not memory:
            raise HTTPException(503, "Memory is unavailable.")
        ok = await asyncio.to_thread(
            memory.review_import,
            int(data.get("id", 0)),
            bool(data.get("approve", False)),
        )
        audit(
            session,
            "memory_review",
            {"memory_id": data.get("id")},
            "reviewed" if ok else "not found",
        )
        return {"updated": ok}

    @app.get("/api/memories/export")
    async def memory_export(request: Request):
        session = require_session(request)
        if not memory:
            raise HTTPException(503, "Memory is unavailable.")
        rows = await asyncio.to_thread(memory.export)
        audit(session, "memory_export", {"count": len(rows)}, "exported JSON")
        return {"memories": rows}

    @app.post("/api/memories/import")
    async def memory_import(request: Request):
        session = require_session(request, csrf=True)
        data = await request.json()
        records = data.get("memories", []) if isinstance(data, dict) else []
        if not memory:
            raise HTTPException(503, "Memory is unavailable.")
        if not isinstance(records, list) or len(records) > 500:
            raise HTTPException(400, "Import must contain at most 500 records.")
        outcomes = await asyncio.to_thread(memory.import_records, records)
        audit(
            session,
            "memory_import",
            {"count": len(records)},
            "imported records are low trust and local only",
        )
        return {"results": outcomes}

    @app.post("/api/memories/wipe")
    async def memory_wipe(request: Request):
        session = require_session(request, csrf=True, reauth=True)
        if not memory:
            raise HTTPException(503, "Memory is unavailable.")
        count = await asyncio.to_thread(memory.wipe)
        audit(
            session, "memory_wipe", {"count": count}, "wiped all records and embeddings"
        )
        return {"deleted": count}

    @app.post("/api/memories/state")
    async def memory_state(request: Request):
        session = require_session(request, csrf=True)
        data = await request.json()
        if not memory:
            raise HTTPException(503, "Memory is unavailable.")
        await asyncio.to_thread(memory.set_off, bool(data.get("off", True)))
        audit(session, "memory_state", {}, "off" if data.get("off", True) else "on")
        return {"off": memory.is_off()}

    @app.get("/api/auth/status")
    async def auth_status(request: Request):
        session = auth.get_session(sid(request))
        return {
            "configured": auth.configured(),
            "authenticated": bool(session),
            "csrf": session["csrf"] if session else None,
            "totp_enabled": auth.totp_enabled,
        }

    @app.post("/api/auth/login")
    async def login(request: Request, response: Response):
        client = hashlib.sha256(
            (request.client.host if request.client else "unknown").encode()
        ).hexdigest()[:24]
        if not auth.configured():
            raise HTTPException(
                503, "Set the dashboard password with the setup CLI first."
            )
        if auth.blocked(client):
            raise HTTPException(429, "Login temporarily delayed after failed attempts.")
        data = await request.json()
        password = data.get("password", "") if isinstance(data, dict) else ""
        code = data.get("totp", "") if isinstance(data, dict) else ""
        if (
            not isinstance(password, str)
            or len(password) > 1024
            or not auth.check_password(password, str(code)[:12])
        ):
            auth.failed(client)
            raise HTTPException(401, "Invalid credentials.")
        with closing(sqlite3.connect(state_db)) as db:
            with db:
                db.execute("DELETE FROM dashboard_failures WHERE client=?", (client,))
        token, csrf, expires = auth.session()
        response.set_cookie(
            "aegis_session",
            token,
            httponly=True,
            secure=secure_cookie,
            samesite="strict",
            max_age=3600,
            path="/",
        )
        audit(
            {"id": hashlib.sha256(token.encode()).hexdigest()}, "login", {}, "success"
        )
        return {"csrf": csrf, "expires_at": expires}

    @app.post("/api/auth/logout")
    async def logout(request: Request):
        session = require_session(request, csrf=True)
        audit(session, "logout", {}, "success")
        auth.logout(sid(request))
        response = JSONResponse({"ok": True})
        response.delete_cookie(
            "aegis_session",
            path="/",
            secure=secure_cookie,
            httponly=True,
            samesite="strict",
        )
        return response

    @app.post("/api/auth/reauth")
    async def reauth(request: Request):
        session = require_session(request, csrf=True)
        data = await request.json()
        if not auth.check_password(
            str(data.get("password", "")), str(data.get("totp", ""))[:12]
        ):
            raise HTTPException(401, "Re-authentication failed.")
        until = auth.reauthenticated(sid(request))
        audit(session, "reauth", {}, "success")
        return {"reauthenticated_until": until}

    @app.get("/api/home")
    async def home_status(request: Request):
        require_session(request)
        if not home_controller:
            return {"enabled": False}
        return {
            "enabled": True,
            "mode": home_controller.mode.value,
            "state": home_controller.state.value,
            "siren_on": home_controller.siren_on,
            "events": home_controller.events[-20:],
            "evidence_configured": bool(os.getenv("HOME_EVIDENCE_DIR")),
        }

    @app.post("/api/home/arm/{mode}")
    async def home_arm(mode: str, request: Request):
        session = require_session(request, csrf=True, reauth=True)
        if not home_controller:
            raise HTTPException(404, "Home security is disabled.")
        try:
            selected = Mode(mode.upper())
            home_controller.arm(selected, authenticated=True)
        except ValueError:
            raise HTTPException(400, "Invalid arming mode.") from None
        audit(session, "home_arm", {"mode": selected.value}, "success")
        return {"mode": selected.value, "state": home_controller.state.value}

    @app.post("/api/home/disarm")
    async def home_disarm(request: Request):
        session = require_session(request, csrf=True, reauth=True)
        if not home_controller:
            raise HTTPException(404, "Home security is disabled.")
        home_controller.disarm(reauthenticated=True, source="dashboard")
        audit(session, "home_disarm", {}, "success")
        return {
            "mode": home_controller.mode.value,
            "state": home_controller.state.value,
        }

    @app.post("/api/home/panic")
    async def home_panic(request: Request):
        session = require_session(request, csrf=True)
        if not home_controller:
            raise HTTPException(404, "Home security is disabled.")
        home_controller.trigger(True, panic=True)
        audit(session, "home_panic", {}, "success")
        return {
            "state": home_controller.state.value,
            "message": "Panic recorded; physical siren and emergency contacts are not configured. Do not confront. Stay safe. Emergency: 999 or 112.",
        }

    @app.get("/api/overview")
    async def overview(request: Request):
        session = require_session(request)
        findings = store.list_findings(statuses=("open",))
        counts = {
            level: sum(1 for item in findings if item["severity"] == level)
            for level in ("critical", "high", "medium", "low", "info")
        }
        with closing(sqlite3.connect(state_db)) as db:
            db.row_factory = sqlite3.Row
            actions = [
                dict(row)
                for row in db.execute(
                    "SELECT id,at,tool,arguments,result FROM actions ORDER BY id DESC LIMIT 10"
                )
            ]
            usage = [
                dict(row)
                for row in db.execute(
                    "SELECT day,total FROM token_usage ORDER BY day DESC LIMIT 30"
                )
            ]
        today = datetime.now().date().isoformat()
        for item in actions:
            item["arguments"] = redact_secrets(str(item["arguments"]))[:600]
            item["result"] = redact_secrets(str(item["result"]))[:600]
        return {
            "agent": "stopped"
            if stopped["value"] or getattr(agent, "stopped", False)
            else "running",
            "monitor": store.state(),
            "phone_api": "running"
            if os.getenv("PHONE_API_ENABLED", "false").lower() == "true"
            and not getattr(agent, "stopped", False)
            else "stopped",
            "heartbeat": store.get_heartbeat(),
            "pending_approvals": len(approval_gate.pending) if approval_gate else 0,
            "open_findings": counts,
            "token_usage": usage,
            "token_limit": getattr(token_limiter, "daily_limit", 0),
            "tokens_today": next(
                (item["total"] for item in usage if item["day"] == today), 0
            ),
            "actions": actions,
            "csrf": session["csrf"],
        }

    @app.get("/api/browser")
    async def browser_status(request: Request):
        require_session(request)
        if not browser_controller:
            return {
                "enabled": False,
                "active": False,
                "task": "",
                "url": "",
                "steps": 0,
                "pending_approvals": 0,
                "pending": [],
            }
        try:
            status = await asyncio.to_thread(browser_controller.status)
            pending = []
            if approval_gate:
                for approval_id, (name, _args, _fn) in list(
                    approval_gate.pending.items()
                ):
                    if name.startswith("browser_"):
                        details = approval_gate.pending_display.get(approval_id, {})
                        pending.append(
                            {
                                "tool": name,
                                "details": redact_secrets(
                                    json.dumps(details, ensure_ascii=False, default=str)
                                ),
                            }
                        )
            return {"enabled": True, **status, "pending": pending}
        except Exception:
            return {
                "enabled": True,
                "active": False,
                "task": "",
                "url": "",
                "steps": 0,
                "pending_approvals": 0,
                "pending": [],
            }

    @app.get("/api/approvals")
    async def approvals(request: Request):
        require_session(request)
        pending = []
        if approval_gate:
            approval_gate.expire_pending()
            for approval_id, (name, arguments, _) in list(
                approval_gate.pending.items()
            ):
                expires = approval_gate.pending_created[approval_id] + _expiry_seconds()
                details = approval_gate.pending_display.get(approval_id, arguments)
                pending.append(
                    {
                        "id": approval_id,
                        "tool": name,
                        "details": redact_secrets(
                            json.dumps(details, ensure_ascii=False, default=str)
                        ),
                        "expires_at": expires,
                        "expired": False,
                    }
                )
            for approval_id, item in approval_gate.recently_expired.items():
                pending.append(
                    {
                        "id": approval_id,
                        "tool": item["name"],
                        "details": redact_secrets(
                            json.dumps(item["display"], ensure_ascii=False, default=str)
                        ),
                        "expires_at": item["expires_at"],
                        "expired": True,
                    }
                )
        return {"items": pending}

    @app.post("/api/approvals/{approval_id}/{decision}")
    async def decide(approval_id: str, decision: str, request: Request):
        session = require_session(request, csrf=True)
        if decision not in {"approve", "reject"} or not approval_gate:
            raise HTTPException(404, "Approval is unavailable.")
        pending = approval_gate.pending.get(approval_id)
        if not pending:
            audit(
                session,
                "approval_" + decision,
                {"approval_id": approval_id},
                "expired_or_used",
            )
            raise HTTPException(409, "Approval expired or already used.")
        if decision == "approve" and auth.get_session(sid(request))[
            "reauth_until"
        ] < int(auth.clock()):
            raise HTTPException(403, "Re-authentication required.")
        name, arguments, _ = pending
        if (
            decision == "approve"
            and name
            in {
                "send_email",
                "delete_event",
                "update_event",
                "create_event",
                "update_signatures",
                "sandbox_analysis",
            }
            and auth.get_session(sid(request))["reauth_until"] < int(auth.clock())
        ):
            raise HTTPException(403, "Re-authentication required.")
        result = approval_gate.decide(approval_id, decision == "approve")
        audit(
            session,
            "approval_" + decision,
            {"approval_id": approval_id, "tool": name},
            result,
        )
        return {"result": redact_secrets(str(result))[:4000]}

    @app.get("/api/actions")
    async def actions(request: Request, q: str = "", tool: str = ""):
        require_session(request)
        with closing(sqlite3.connect(state_db)) as db:
            rows = db.execute(
                "SELECT id,at,tool,arguments,result,prev_hash,row_hash FROM actions ORDER BY id DESC LIMIT 500"
            ).fetchall()
        result = []
        for row in rows:
            item = {
                "id": row[0],
                "at": row[1],
                "tool": row[2],
                "arguments": redact_secrets(row[3])[:1000],
                "result": redact_secrets(row[4])[:1000],
                "prev_hash": row[5],
                "row_hash": row[6],
            }
            if q.lower() in json.dumps(item).lower() and (
                not tool or tool.lower() in item["tool"].lower()
            ):
                result.append(item)
        return {"items": result}

    @app.post("/api/actions/verify")
    async def verify_actions(request: Request):
        session = require_session(request, csrf=True)
        verified = log.verify_log()
        result = {
            **verified,
            "intact": verified["ok"],
            "broken_at": verified["first_bad_id"],
        }
        audit(
            session,
            "verify_chain",
            {},
            "chain intact"
            if result["ok"]
            else f"chain broken at row {result['first_bad_id']}",
        )
        return result

    @app.get("/api/findings")
    async def findings(request: Request):
        require_session(request)
        return {
            "items": store.list_findings(statuses=("open", "acknowledged", "ignored"))
        }

    @app.post("/api/findings/{finding_id}/{action}")
    async def finding_action(finding_id: str, action: str, request: Request):
        session = require_session(request, csrf=True)
        if action not in {"ack", "snooze", "ignore", "explain"} or not store.get(
            finding_id
        ):
            raise HTTPException(404, "Finding or action unavailable.")
        store.action(finding_id, action)
        audit(session, "finding_" + action, {"finding_id": finding_id}, "success")
        return {"ok": True}

    @app.post("/api/chat")
    async def chat(request: Request):
        session = require_session(request, csrf=True)
        data = await request.json()
        text = data.get("text", "") if isinstance(data, dict) else ""
        if not isinstance(text, str) or not text.strip() or len(text) > 8000:
            raise HTTPException(400, "Message must contain 1 to 8000 characters.")
        if stopped["value"] or not agent or agent.stopped:
            raise HTTPException(503, "Aegis is stopped.")
        result = await __import__("asyncio").to_thread(agent.run, text)
        audit(session, "chat", {"message_length": len(text)}, "completed")
        return {"response": redact_secrets(result)[:8000]}

    @app.post("/api/stop")
    async def stop(request: Request):
        session = require_session(request, csrf=True)
        stopped["value"] = True
        if agent:
            agent.stop()
        store.set_state("stopped")
        if stop_components:
            stop_components()
        audit(session, "kill_switch", {}, "agent, monitoring, and phone API stopped")
        return {"stopped": True}

    @app.post("/api/resume")
    async def resume(request: Request):
        session = require_session(request, csrf=True, reauth=True)
        stopped["value"] = False
        if agent:
            agent.resume() if hasattr(agent, "resume") else setattr(
                agent, "stopped", False
            )
        store.set_state("running")
        if resume_components:
            resume_components()
        audit(session, "resume", {}, "agent and monitoring resumed")
        return {"stopped": False}

    @app.get("/api/scans")
    async def scans(request: Request):
        require_session(request)
        with closing(sqlite3.connect(state_db)) as db:
            rows = db.execute(
                "SELECT at,tool,arguments,result FROM actions WHERE tool IN ('scan_file','scan_url','sandbox_analysis') ORDER BY id DESC LIMIT 100"
            ).fetchall()
        return {
            "items": [
                {
                    "at": r[0],
                    "tool": r[1],
                    "arguments": redact_secrets(r[2])[:800],
                    "result": redact_secrets(r[3])[:1200],
                }
                for r in rows
            ]
        }

    @app.post("/api/scans/url")
    async def scan_url(request: Request):
        session = require_session(request, csrf=True)
        data = await request.json()
        url = data.get("url", "") if isinstance(data, dict) else ""
        if not isinstance(url, str) or len(url) > 2048:
            raise HTTPException(400, "Invalid URL.")
        from aegis.tools.urlscan import scan_url as run_url_scan

        try:
            result = await asyncio.to_thread(run_url_scan, url)
        except ValueError as exc:
            raise HTTPException(400, str(exc)[:200])
        audit(
            session,
            "scan_url",
            {"url_sha256": hashlib.sha256(url.encode()).hexdigest()},
            result.get("verdict", "unknown"),
        )
        return result

    @app.post("/api/scans/file")
    async def scan_file(request: Request):
        session = require_session(request, csrf=True)
        limit = max(1, int(os.getenv("MAX_SCAN_SIZE_MB", "20"))) * 1024 * 1024
        parts, size = [], 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                raise HTTPException(413, "File exceeds the configured scan size.")
            parts.append(chunk)
        content = b"".join(parts)
        if not content:
            raise HTTPException(
                413, "File is empty or exceeds the configured scan size."
            )
        from aegis.tools.filescan import (
            create_quarantine_path,
            scan_file as run_file_scan,
        )

        path = create_quarantine_path()
        try:
            path.write_bytes(content)
            try:
                path.chmod(0o600)
            except OSError:
                pass
            result = await asyncio.to_thread(run_file_scan, str(path))
            audit(
                session,
                "scan_file",
                {"hash": result.get("sha256", "unknown")},
                result.get("verdict", "unknown"),
            )
            return result
        finally:
            path.unlink(missing_ok=True)

    @app.get("/api/events")
    async def events(request: Request):
        require_session(request)

        async def stream():
            last = ""
            while True:
                if await request.is_disconnected():
                    break
                with closing(sqlite3.connect(state_db)) as db:
                    action = db.execute(
                        "SELECT COALESCE(MAX(id),0) FROM actions"
                    ).fetchone()[0]
                payload = json.dumps(
                    {
                        "latest_action": action,
                        "pending_approvals": len(approval_gate.pending)
                        if approval_gate
                        else 0,
                        "findings": len(store.list_findings(statuses=("open",))),
                    }
                )
                if payload != last:
                    yield "data: " + payload + "\n\n"
                    last = payload
                await asyncio.sleep(3)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/api/email")
    async def email(request: Request):
        require_session(request)
        if time.time() - email_cache["at"] > 30:
            try:
                from aegis.tools.gmail import list_unread

                email_cache["items"] = await asyncio.to_thread(list_unread, 20)
                email_cache["at"] = time.time()
            except Exception:
                return {
                    "items": [],
                    "status": "Gmail is unavailable or not authorized.",
                }
        return {"items": email_cache["items"], "status": "unread metadata"}

    @app.get("/api/phone")
    async def phone(request: Request):
        require_session(request)
        items = [
            item
            for item in store.list_findings(
                statuses=("open", "acknowledged", "ignored")
            )
            if item["source"] == "android_audit"
        ]
        with closing(sqlite3.connect(state_db)) as db:
            row = db.execute(
                "SELECT MAX(at) FROM actions WHERE tool='android_audit_command'"
            ).fetchone()
        last_audit = (
            row[0]
            if row and row[0]
            else max((item["timestamp"] for item in items), default=None)
        )
        return {
            "items": items,
            "last_audit": last_audit,
            "wireless_debugging_reminder": True,
        }

    @app.get("/api/usage")
    async def usage(request: Request):
        require_session(request)
        with closing(sqlite3.connect(state_db)) as db:
            daily = db.execute(
                "SELECT day,total FROM token_usage ORDER BY day DESC LIMIT 90"
            ).fetchall()
            per_tool = db.execute(
                "SELECT day,tool,total FROM token_usage_by_tool ORDER BY day DESC,tool LIMIT 500"
            ).fetchall()
        with closing(sqlite3.connect(store.db_path)) as db:
            findings_daily = db.execute(
                "SELECT substr(timestamp,1,10),count(*) FROM findings GROUP BY substr(timestamp,1,10) ORDER BY 1 DESC LIMIT 90"
            ).fetchall()
        spike_limit = int(os.getenv("TOKEN_SPIKE_THRESHOLD", "20000"))
        return {
            "daily": [
                {"day": x, "tokens": y, "spike": y >= spike_limit} for x, y in daily
            ],
            "findings_daily": [{"day": x, "findings": y} for x, y in findings_daily],
            "per_tool": [{"day": x, "tool": y, "tokens": z} for x, y, z in per_tool],
            "limit": getattr(token_limiter, "daily_limit", 0),
            "estimated_cost": None,
            "cost_note": "No configured model price table; token counts are shown without a cost estimate.",
        }

    @app.get("/api/models")
    async def models_status(request: Request):
        require_session(request)
        if not model_router:
            return {
                "available": False,
                "degraded": False,
                "local": {"available": False},
                "budgets": {},
                "usage": {},
            }
        status = await asyncio.to_thread(model_router.status)
        with closing(sqlite3.connect(state_db)) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                "SELECT at,arguments,result FROM actions WHERE tool IN ('model_route','model_batch','model_cache_hit','model_override') ORDER BY id DESC LIMIT 50"
            ).fetchall()
        status["events"] = [
            {
                "at": row["at"],
                "arguments": redact_secrets(row["arguments"]),
                "result": redact_secrets(row["result"]),
            }
            for row in rows
        ]
        status["available"] = True
        return status

    @app.post("/api/models/override")
    async def models_override(request: Request):
        session = require_session(request, csrf=True)
        if not model_router:
            raise HTTPException(503, "Model routing is unavailable.")
        data = await request.json()
        tier = data.get("tier") if isinstance(data, dict) else None
        one_request = (
            data.get("one_request", False) if isinstance(data, dict) else False
        )
        if tier not in {
            "auto",
            "fast",
            "standard",
            "strong",
            "local",
        } or not isinstance(one_request, bool):
            raise HTTPException(
                400, "Tier must be auto, fast, standard, strong, or local."
            )
        model_router.override = None if tier == "auto" or one_request else tier
        if one_request and tier != "auto":
            model_router.force_tier(tier, one_request=True)
        log.record(
            "dashboard_model_override",
            {"tier": tier, "one_request": one_request},
            "routing preference updated",
        )
        audit(
            session,
            "model_override",
            {"tier": tier, "one_request": one_request},
            "updated",
        )
        return await asyncio.to_thread(model_router.status)

    @app.post("/api/settings/token-limit")
    async def token_limit_setting(request: Request):
        session = require_session(request, csrf=True, reauth=True)
        data = await request.json()
        try:
            limit = int(data.get("limit")) if isinstance(data, dict) else 0
        except (TypeError, ValueError):
            limit = 0
        if limit < 1 or limit > 1_000_000_000 or token_limiter is None:
            raise HTTPException(400, "Token limit must be between 1 and 1,000,000,000.")
        token_limiter.daily_limit = limit
        from dotenv import set_key

        env_path = Path(__file__).resolve().parents[1] / ".env"
        os.environ["DAILY_TOKEN_LIMIT"] = str(limit)
        set_key(str(env_path), "DAILY_TOKEN_LIMIT", str(limit))
        audit(session, "token_limit", {"limit": limit}, "updated")
        return {"limit": limit}

    @app.get("/api/settings")
    async def settings(request: Request):
        require_session(request)
        keys = (
            "ANTHROPIC_API_KEY",
            "GOOGLE_TOKEN_FILE",
            "VT_API_KEY",
            "PHONE_API_TOKEN",
        )
        safe = {
            key: ("configured" if os.getenv(key) else "not configured") for key in keys
        }
        return {
            "secrets": safe,
            "monitor_state": store.state(),
            "quiet_start": store.get_setting(
                "QUIET_START", os.getenv("QUIET_START", "22:00")
            ),
            "quiet_end": store.get_setting(
                "QUIET_END", os.getenv("QUIET_END", "07:00")
            ),
            "alert_cooldown_hours": store.get_setting(
                "ALERT_COOLDOWN_HOURS", os.getenv("ALERT_COOLDOWN_HOURS", "24")
            ),
            "max_alerts_per_hour": store.get_setting(
                "MAX_ALERTS_PER_HOUR", os.getenv("MAX_ALERTS_PER_HOUR", "10")
            ),
        }

    @app.post("/api/settings/monitor")
    async def monitor_setting(request: Request):
        session = require_session(request, csrf=True, reauth=True)
        data = await request.json()
        state = data.get("state") if isinstance(data, dict) else None
        if state not in {"running", "paused"}:
            raise HTTPException(400, "Monitor state must be running or paused.")
        store.set_state(state)
        audit(session, "monitor_state", {"state": state}, "success")
        return {"monitor_state": state}

    @app.post("/api/settings/update")
    async def update_settings(request: Request):
        session = require_session(request, csrf=True, reauth=True)
        data = await request.json()
        if not isinstance(data, dict):
            raise HTTPException(400, "Expected settings object.")
        allowed = {
            "QUIET_START",
            "QUIET_END",
            "ALERT_COOLDOWN_HOURS",
            "MAX_ALERTS_PER_HOUR",
        }
        if set(data) - allowed:
            raise HTTPException(400, "One or more settings cannot be changed here.")
        updates = {}
        for key, value in data.items():
            if key in {"QUIET_START", "QUIET_END"}:
                import re

                if not isinstance(value, str) or not re.fullmatch(
                    r"(?:[01]\d|2[0-3]):[0-5]\d", value
                ):
                    raise HTTPException(400, "Quiet hours must use HH:MM.")
            else:
                try:
                    number = int(value)
                except (TypeError, ValueError):
                    raise HTTPException(400, "Numeric settings must be whole numbers.")
                if not 0 <= number <= 10000:
                    raise HTTPException(400, "Numeric setting outside allowed range.")
                value = str(number)
            updates[key] = str(value)
        if updates:
            from dotenv import set_key

            env_path = Path(__file__).resolve().parents[1] / ".env"
            for key, value in updates.items():
                os.environ[key] = value
                store.set_setting(key, value)
                set_key(str(env_path), key, value)
        audit(session, "settings_update", {"keys": sorted(updates)}, "success")
        return {"updated": sorted(updates)}

    @app.post("/api/settings/rotate-phone-token")
    async def rotate_token(request: Request):
        session = require_session(request, csrf=True, reauth=True)
        if not rotate_phone_token:
            raise HTTPException(503, "Phone API token rotation is unavailable.")
        rotate_phone_token()
        audit(session, "rotate_phone_token", {}, "rotated")
        return {"rotated": True}

    return app
