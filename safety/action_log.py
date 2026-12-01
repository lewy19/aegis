import json
import hashlib
import sqlite3
from datetime import datetime, timezone
from aegis.core.sanitize import redact_secrets


class ActionLog:
    def __init__(self, db_path: str):
        self.db_path = db_path
        with sqlite3.connect(db_path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS actions (id INTEGER PRIMARY KEY, at TEXT, tool TEXT, arguments TEXT, result TEXT)")

    def record(self, tool: str, arguments, result) -> None:
        # Bodies and credentials must never enter the audit log.
        def scrub(value):
            if isinstance(value, dict):
                return {key: ("[redacted]" if key.lower() in {"body", "access_token", "refresh_token", "token", "credentials", "client_secret"} else scrub(item))
                        for key, item in value.items()}
            if isinstance(value, list): return [scrub(item) for item in value]
            if isinstance(value, str): return redact_secrets(value)
            return value
        safe = scrub(arguments) if isinstance(arguments, (dict, list)) else {}
        if tool == "scan_url" and isinstance(arguments, dict) and isinstance(arguments.get("url"), str):
            safe = {"url_sha256": hashlib.sha256(arguments["url"].encode()).hexdigest()}
        if tool == "scan_file": safe = {"file_hash": "reported in scan result; local path omitted"}
        if tool in {"read_email", "list_unread", "search_email"}:
            safe_result = "[email data omitted from audit log]"
        elif tool in {"scan_file", "scan_url"} and isinstance(result, dict):
            safe_result = json.dumps({"hash": result.get("sha256", result.get("url_sha256")), "verdict": result.get("verdict")})
            safe = {"hash": result.get("sha256", result.get("url_sha256"))}
        elif tool in {"scan_file", "scan_url"}:
            safe_result = json.dumps({"verdict": "unknown"})
            if tool == "scan_url" and isinstance(arguments, dict) and isinstance(arguments.get("url"), str):
                safe = {"hash": hashlib.sha256(arguments["url"].encode()).hexdigest()}
        else:
            safe_result = redact_secrets(str(result)[:4000])
        with sqlite3.connect(self.db_path) as db:
            db.execute("INSERT INTO actions(at,tool,arguments,result) VALUES(?,?,?,?)",
                       (datetime.now(timezone.utc).isoformat(), tool, json.dumps(safe, default=str), safe_result))

    def record_scan(self, tool: str, identifier: str, verdict: str) -> None:
        """Record only a digest/identifier and the scan verdict, never source data."""
        with sqlite3.connect(self.db_path) as db:
            db.execute("INSERT INTO actions(at,tool,arguments,result) VALUES(?,?,?,?)",
                (datetime.now(timezone.utc).isoformat(), tool, json.dumps({"hash_or_id": identifier}), json.dumps({"verdict": verdict})))
