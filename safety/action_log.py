"""Append-only SQLite action log with a verifiable SHA-256 hash chain."""

import hashlib
import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from aegis.core.sanitize import redact_secrets


def _canonical(row):
    return json.dumps(row, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _row_hash(previous, row_id, at, tool, arguments, result):
    payload = [previous, row_id, at, tool, arguments, result]
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def _anchor_hash(previous, anchor_id, last_row_id, last_row_hash, timestamp):
    payload = [previous, anchor_id, last_row_id, last_row_hash, timestamp]
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


class VerificationResult(dict):
    """Detailed verification result that remains truthy exactly when intact."""

    def __bool__(self):
        return bool(self["ok"])


class ActionLog:
    def __init__(self, db_path: str):
        self.db_path = db_path
        default_anchor = (
            "data/log_anchors.db"
            if db_path == os.getenv("AEGIS_DB", "aegis.db")
            else str(Path(db_path).with_name("log_anchors.db"))
        )
        self.anchor_db_path = os.getenv("LOG_ANCHOR_DB", default_anchor)
        self._anchor_storage_error = None
        anchor_exists = Path(self.anchor_db_path).is_file()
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
        with closing(sqlite3.connect(db_path)) as db:
            initialized = db.execute(
                "SELECT value FROM action_log_meta WHERE key='anchor_checkpoint'"
            ).fetchone()
        if initialized and not anchor_exists:
            self._anchor_storage_error = "anchor database missing"
            return
        if Path(self.anchor_db_path).resolve() == Path(db_path).resolve():
            self._anchor_storage_error = "anchor database must be separate"
            return
        try:
            Path(self.anchor_db_path).parent.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect(self.anchor_db_path)) as db:
                with db:
                    db.execute(
                        "CREATE TABLE IF NOT EXISTS anchors (anchor_id INTEGER PRIMARY KEY, last_row_id INTEGER NOT NULL, last_row_hash TEXT NOT NULL, timestamp TEXT NOT NULL, prev_hash TEXT NOT NULL, anchor_hash TEXT NOT NULL)"
                    )
                    db.execute(
                        "CREATE TABLE IF NOT EXISTS anchor_delivery (anchor_id INTEGER PRIMARY KEY, delivered INTEGER NOT NULL DEFAULT 0)"
                    )
                    db.execute(
                        "CREATE TRIGGER IF NOT EXISTS anchors_no_update BEFORE UPDATE ON anchors BEGIN SELECT RAISE(ABORT,'anchors are append-only'); END"
                    )
                    db.execute(
                        "CREATE TRIGGER IF NOT EXISTS anchors_no_delete BEFORE DELETE ON anchors BEGIN SELECT RAISE(ABORT,'anchors are append-only'); END"
                    )
        except (sqlite3.Error, OSError):
            self._anchor_storage_error = "anchor database unavailable"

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
        return bool(self.verify_log())

    def verify_log(self) -> VerificationResult:
        """Verify the local hash chain and all separately stored external anchors."""
        try:
            with closing(sqlite3.connect(self.db_path)) as db:
                rows = db.execute(
                    "SELECT id,at,tool,arguments,result,prev_hash,row_hash FROM actions ORDER BY id"
                ).fetchall()
                checkpoint_row = db.execute(
                    "SELECT value FROM action_log_meta WHERE key='anchor_checkpoint'"
                ).fetchone()
            checkpoint = json.loads(checkpoint_row[0]) if checkpoint_row else None
            storage_reason = None
            if self._anchor_storage_error:
                storage_reason = (
                    "anchor mismatch"
                    if self._anchor_storage_error == "anchor database missing"
                    else "verification error"
                )
            elif checkpoint_row and not Path(self.anchor_db_path).is_file():
                storage_reason = "anchor mismatch"
            anchors = []
            if storage_reason is None:
                with closing(sqlite3.connect(self.anchor_db_path)) as db:
                    triggers = {
                        row[0]
                        for row in db.execute(
                            "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='anchors'"
                        )
                    }
                    if not {"anchors_no_update", "anchors_no_delete"}.issubset(
                        triggers
                    ):
                        return VerificationResult(
                            ok=False, first_bad_id=None, reason="anchor mismatch"
                        )
                    anchors = db.execute(
                        "SELECT anchor_id,last_row_id,last_row_hash,timestamp,prev_hash,anchor_hash FROM anchors ORDER BY anchor_id"
                    ).fetchall()
            anchored_through = max(
                (item[1] for item in anchors),
                default=(checkpoint or {}).get("last_row_id", 0),
            )
            previous = "0" * 64
            for (
                row_id,
                at,
                tool,
                arguments,
                result,
                stored_previous,
                stored_hash,
            ) in rows:
                if stored_previous != previous or stored_hash != _row_hash(
                    previous, row_id, at, tool, arguments, result
                ):
                    reason = (
                        "anchor mismatch"
                        if row_id <= anchored_through
                        else "hash chain mismatch"
                    )
                    return VerificationResult(
                        ok=False, first_bad_id=row_id, reason=reason
                    )
                previous = stored_hash
            if storage_reason:
                return VerificationResult(
                    ok=False,
                    first_bad_id=None,
                    reason=storage_reason,
                )
            if (checkpoint is None) != (not anchors):
                return VerificationResult(
                    ok=False, first_bad_id=None, reason="anchor mismatch"
                )
            previous_anchor = "0" * 64
            by_id = {row[0]: row for row in rows}
            for expected_id, anchor in enumerate(anchors, start=1):
                anchor_id, last_row_id, last_row_hash, timestamp, prev_hash, digest = (
                    anchor
                )
                if (
                    anchor_id != expected_id
                    or prev_hash != previous_anchor
                    or digest
                    != _anchor_hash(
                        previous_anchor,
                        anchor_id,
                        last_row_id,
                        last_row_hash,
                        timestamp,
                    )
                ):
                    return VerificationResult(
                        ok=False, first_bad_id=last_row_id, reason="anchor mismatch"
                    )
                source_row = by_id.get(last_row_id)
                if not source_row or source_row[6] != last_row_hash:
                    return VerificationResult(
                        ok=False, first_bad_id=last_row_id, reason="anchor mismatch"
                    )
                previous_anchor = digest
            expected_checkpoint = (
                {
                    "anchor_id": anchors[-1][0],
                    "anchor_hash": anchors[-1][5],
                    "last_row_id": anchors[-1][1],
                }
                if anchors
                else None
            )
            if checkpoint != expected_checkpoint:
                return VerificationResult(
                    ok=False,
                    first_bad_id=anchors[-1][1] if anchors else None,
                    reason="anchor mismatch",
                )
        except (sqlite3.Error, OSError, ValueError, TypeError, KeyError):
            return VerificationResult(
                ok=False, first_bad_id=None, reason="verification error"
            )
        return VerificationResult(ok=True, first_bad_id=None, reason="ok")

    def verify_chain_detail(self):
        result = self.verify_log()
        return {
            "intact": result["ok"],
            "broken_at": result["first_bad_id"],
            **result,
        }

    def _set_anchor_checkpoint(self, anchor_id, anchor_hash, last_row_id):
        value = json.dumps(
            {
                "anchor_id": anchor_id,
                "anchor_hash": anchor_hash,
                "last_row_id": last_row_id,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                db.execute(
                    "INSERT OR REPLACE INTO action_log_meta(key,value) VALUES('anchor_checkpoint',?)",
                    (value,),
                )

    def anchor_if_due(self, force=False, interval_minutes=None):
        """Append an anchor when due; delivery is retried independently."""
        verification = self.verify_log()
        if not verification["ok"]:
            raise RuntimeError("Action log verification failed; anchor not written.")
        interval = interval_minutes or _positive_minutes(
            os.getenv("LOG_ANCHOR_INTERVAL_MINUTES", "60"), 60
        )
        with closing(sqlite3.connect(self.anchor_db_path)) as db:
            prior = db.execute(
                "SELECT anchor_id,timestamp FROM anchors ORDER BY anchor_id DESC LIMIT 1"
            ).fetchone()
        if prior and not force:
            try:
                anchored_at = datetime.fromisoformat(prior[1])
            except ValueError as exc:
                raise RuntimeError("Stored anchor timestamp is invalid.") from exc
            if datetime.now(timezone.utc) - anchored_at < timedelta(minutes=interval):
                return None
        with closing(sqlite3.connect(self.db_path)) as db:
            last = db.execute(
                "SELECT id,row_hash FROM actions ORDER BY id DESC LIMIT 1"
            ).fetchone()
        if not last:
            self._append("log_anchor_baseline", {}, "Initial anchor baseline")
            with closing(sqlite3.connect(self.db_path)) as db:
                last = db.execute(
                    "SELECT id,row_hash FROM actions ORDER BY id DESC LIMIT 1"
                ).fetchone()
        row_id, row_hash = last
        timestamp = datetime.now(timezone.utc).isoformat()
        anchor_id = prior[0] + 1 if prior else 1
        with closing(
            sqlite3.connect(self.anchor_db_path, isolation_level="IMMEDIATE")
        ) as db:
            with db:
                row = db.execute(
                    "SELECT anchor_hash FROM anchors ORDER BY anchor_id DESC LIMIT 1"
                ).fetchone()
                previous = row[0] if row else "0" * 64
                digest = _anchor_hash(previous, anchor_id, row_id, row_hash, timestamp)
                db.execute(
                    "INSERT INTO anchors(anchor_id,last_row_id,last_row_hash,timestamp,prev_hash,anchor_hash) VALUES(?,?,?,?,?,?)",
                    (anchor_id, row_id, row_hash, timestamp, previous, digest),
                )
                db.execute(
                    "INSERT INTO anchor_delivery(anchor_id,delivered) VALUES(?,0)",
                    (anchor_id,),
                )
        self._set_anchor_checkpoint(anchor_id, digest, row_id)
        return {
            "anchor_id": anchor_id,
            "last_row_id": row_id,
            "last_row_hash": row_hash,
            "timestamp": timestamp,
            "anchor_hash": digest,
        }

    def pending_anchors(self):
        with closing(sqlite3.connect(self.anchor_db_path)) as db:
            rows = db.execute(
                "SELECT a.anchor_id,a.last_row_id,a.last_row_hash,a.timestamp,a.anchor_hash FROM anchors a LEFT JOIN anchor_delivery d USING(anchor_id) WHERE COALESCE(d.delivered,0)=0 ORDER BY a.anchor_id"
            ).fetchall()
        return [
            {
                "anchor_id": row[0],
                "last_row_id": row[1],
                "last_row_hash": row[2],
                "timestamp": row[3],
                "anchor_hash": row[4],
            }
            for row in rows
        ]

    def mark_anchor_delivered(self, anchor_id):
        with closing(sqlite3.connect(self.anchor_db_path)) as db:
            with db:
                db.execute(
                    "UPDATE anchor_delivery SET delivered=1 WHERE anchor_id=?",
                    (anchor_id,),
                )


def _positive_minutes(value, default):
    try:
        return max(1, int(value))
    except (TypeError, ValueError):
        return default
