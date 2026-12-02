"""Append-only SQLite action log with a verifiable SHA-256 hash chain."""

import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from aegis.core.sanitize import redact_secrets


def _canonical(row):
    return json.dumps(row, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _row_hash(previous, row_id, at, tool, arguments, result):
    payload = [previous, row_id, at, tool, arguments, result]
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


class ActionLog:
    def __init__(self, db_path: str):
        self.db_path = db_path
        with closing(sqlite3.connect(db_path)) as db:
            with db:
                db.execute(
                    "CREATE TABLE IF NOT EXISTS actions (id INTEGER PRIMARY KEY, at TEXT, tool TEXT, arguments TEXT, result TEXT)"
                )
                columns = {row[1] for row in db.execute("PRAGMA table_info(actions)")}
                if "prev_hash" not in columns:
                    db.execute(
                        "ALTER TABLE actions ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''"
                    )
                if "row_hash" not in columns:
                    db.execute(
                        "ALTER TABLE actions ADD COLUMN row_hash TEXT NOT NULL DEFAULT ''"
                    )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS action_log_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
                )
                migrated = db.execute(
                    "SELECT value FROM action_log_meta WHERE key='chain_version'"
                ).fetchone()
                if not migrated:
                    previous = "0" * 64
                    for row_id, at, tool, arguments, result in db.execute(
                        "SELECT id,at,tool,arguments,result FROM actions ORDER BY id"
                    ).fetchall():
                        row_hash = _row_hash(
                            previous, row_id, at, tool, arguments, result
                        )
                        db.execute(
                            "UPDATE actions SET prev_hash=?,row_hash=? WHERE id=?",
                            (previous, row_hash, row_id),
                        )
                        previous = row_hash
                    db.execute(
                        "INSERT INTO action_log_meta(key,value) VALUES('chain_version','1')"
                    )
                db.execute(
                    "CREATE TRIGGER IF NOT EXISTS actions_no_update BEFORE UPDATE ON actions BEGIN SELECT RAISE(ABORT,'action log is append-only'); END"
                )
                db.execute(
                    "CREATE TRIGGER IF NOT EXISTS actions_no_delete BEFORE DELETE ON actions BEGIN SELECT RAISE(ABORT,'action log is append-only'); END"
                )

    def _append(self, tool, arguments, result):
        at = datetime.now(timezone.utc).isoformat()
        args_json = redact_secrets(
            json.dumps(arguments, ensure_ascii=True, default=str)
        )
        result_json = redact_secrets(
            result
            if isinstance(result, str)
            else json.dumps(result, ensure_ascii=True, default=str)
        )
        with closing(sqlite3.connect(self.db_path, isolation_level="IMMEDIATE")) as db:
            with db:
                last = db.execute(
                    "SELECT row_hash FROM actions ORDER BY id DESC LIMIT 1"
                ).fetchone()
                previous = last[0] if last else "0" * 64
                row_id = db.execute(
                    "SELECT COALESCE(MAX(id),0)+1 FROM actions"
                ).fetchone()[0]
                digest = _row_hash(previous, row_id, at, tool, args_json, result_json)
                db.execute(
                    "INSERT INTO actions(id,at,tool,arguments,result,prev_hash,row_hash) VALUES(?,?,?,?,?,?,?)",
                    (row_id, at, tool, args_json, result_json, previous, digest),
                )

    def record(self, tool: str, arguments, result) -> None:
        def scrub(value):
            if isinstance(value, dict):

                def sensitive_key(key):
                    normalized = key.lower()
                    return (
                        normalized
                        in {
                            "body",
                            "key",
                            "api_key",
                            "apikey",
                            "authorization",
                            "access_token",
                            "refresh_token",
                            "token",
                            "credentials",
                            "client_secret",
                            "password",
                            "secret",
                        }
                        or any(
                            part in normalized
                            for part in (
                                "token",
                                "secret",
                                "credential",
                                "password",
                                "apikey",
                            )
                        )
                        or normalized.endswith("_key")
                    )

                return {
                    key: ("[redacted]" if sensitive_key(key) else scrub(item))
                    for key, item in value.items()
                }
            if isinstance(value, list):
                return [scrub(item) for item in value]
            if isinstance(value, str):
                return redact_secrets(value)
            return value

        def _safe_result_text(value):
            value = scrub(value)
            return (
                json.dumps(value, ensure_ascii=True, default=str)
                if isinstance(value, (dict, list))
                else redact_secrets(str(value))
            )

        safe = scrub(arguments) if isinstance(arguments, (dict, list)) else {}
        if tool in {
            "analyze_screenshot",
            "check_page_phishing",
            "explain_error",
            "read_text",
            "vision_analysis",
        }:
            safe = {
                "trigger": arguments.get("trigger", "agent_tool")
                if isinstance(arguments, dict)
                else "agent_tool",
                "window_category": arguments.get("window_category", "unspecified")
                if isinstance(arguments, dict)
                else "unspecified",
                "tool": tool,
            }
            result = "[vision content omitted from audit log]"
        if (
            tool == "scan_url"
            and isinstance(arguments, dict)
            and isinstance(arguments.get("url"), str)
        ):
            safe = {"url_sha256": hashlib.sha256(arguments["url"].encode()).hexdigest()}
        if tool == "scan_file":
            safe = {"file_hash": "reported in scan result; local path omitted"}
        if tool == "sandbox_analysis":
            safe = (
                {"sha256": arguments.get("sha256", arguments.get("hash", "unknown"))}
                if isinstance(arguments, dict)
                else {}
            )
            try:
                report = json.loads(result) if isinstance(result, str) else result
                safe_result = json.dumps(
                    {
                        "container_id": report.get("container_id"),
                        "duration_seconds": report.get("duration_seconds"),
                        "verdict": report.get("verdict", "inconclusive"),
                    }
                )
            except (ValueError, TypeError, AttributeError):
                safe_result = redact_secrets(str(result)[:1000])
        elif tool in {"read_email", "list_unread", "search_email"}:
            safe_result = "[email data omitted from audit log]"
        elif tool in {"scan_file", "scan_url"} and isinstance(result, dict):
            safe_result = json.dumps(
                {
                    "hash": result.get("sha256", result.get("url_sha256")),
                    "verdict": result.get("verdict"),
                }
            )
            safe = {"hash": result.get("sha256", result.get("url_sha256"))}
        elif tool in {"scan_file", "scan_url"}:
            safe_result = json.dumps({"verdict": "unknown"})
            if (
                tool == "scan_url"
                and isinstance(arguments, dict)
                and isinstance(arguments.get("url"), str)
            ):
                safe = {"hash": hashlib.sha256(arguments["url"].encode()).hexdigest()}
        elif tool != "sandbox_analysis":
            safe_result = _safe_result_text(result)[:4000]
        self._append(tool, safe, safe_result)

    def record_scan(self, tool: str, identifier: str, verdict: str) -> None:
        self._append(tool, {"hash_or_id": identifier}, {"verdict": verdict})

    def verify_chain(self) -> bool:
        return self.verify_chain_detail()["intact"]

    def verify_chain_detail(self):
        with closing(sqlite3.connect(self.db_path)) as db:
            rows = db.execute(
                "SELECT id,at,tool,arguments,result,prev_hash,row_hash FROM actions ORDER BY id"
            ).fetchall()
        previous = "0" * 64
        for row_id, at, tool, arguments, result, stored_previous, stored_hash in rows:
            if stored_previous != previous or stored_hash != _row_hash(
                previous, row_id, at, tool, arguments, result
            ):
                return {"intact": False, "broken_at": row_id}
            previous = stored_hash
        return {"intact": True, "broken_at": None}
