"""SQLite findings store, monitor control state, counters, and heartbeat."""

import hashlib
import json
import os
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from aegis.core.sanitize import redact_secrets

SEVERITIES = {"info", "low", "medium", "high", "critical"}


def now_utc():
    return datetime.now(timezone.utc).isoformat()


class Finding:
    def __init__(
        self,
        source,
        rule,
        severity,
        title,
        details,
        evidence=None,
        identity=None,
        timestamp=None,
    ):
        if severity not in SEVERITIES:
            raise ValueError("Finding severity is invalid.")
        self.source, self.rule, self.severity = source, rule, severity
        self.title = title[:240]
        self.details = details[:1500]
        self.evidence = evidence or {}
        self.timestamp = timestamp or now_utc()
        key = identity if identity is not None else self.evidence
        raw = json.dumps(
            [source, rule, key], sort_keys=True, ensure_ascii=True, default=str
        )
        self.id = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def as_dict(self):
        return {
            "id": self.id,
            "source": self.source,
            "rule": self.rule,
            "severity": self.severity,
            "title": self.title,
            "details": self.details,
            "evidence": self.evidence,
            "timestamp": self.timestamp,
        }


class FindingsStore:
    def __init__(self, db_path=None):
        self.db_path = db_path or os.getenv("FINDINGS_DB", "data/findings.db")
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                db.execute("""CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY, source TEXT NOT NULL, rule TEXT NOT NULL, severity TEXT NOT NULL,
                    title TEXT NOT NULL, details TEXT NOT NULL, evidence TEXT NOT NULL, timestamp TEXT NOT NULL,
                    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, occurrences INTEGER NOT NULL DEFAULT 1,
                    last_alert TEXT, status TEXT NOT NULL DEFAULT 'open', snooze_until TEXT,
                    explain_requested INTEGER NOT NULL DEFAULT 0)""")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS deliveries (finding_id TEXT NOT NULL, bucket TEXT NOT NULL, queued_at TEXT NOT NULL, sent_at TEXT, PRIMARY KEY(finding_id,bucket))"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS ignored_patterns (source TEXT NOT NULL, rule TEXT NOT NULL, ignored_at TEXT NOT NULL, PRIMARY KEY(source,rule))"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS monitor_control (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
                )
                db.execute(
                    "INSERT OR IGNORE INTO monitor_control(key,value) VALUES('state','running')"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS monitor_heartbeat (name TEXT PRIMARY KEY, checked_at TEXT NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS monitor_counters (name TEXT NOT NULL, at TEXT NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS monitor_baselines (name TEXT PRIMARY KEY, value TEXT NOT NULL, learned_at TEXT NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS file_baselines (path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, mode INTEGER NOT NULL, size INTEGER NOT NULL, seen_at TEXT NOT NULL, exists_now INTEGER NOT NULL DEFAULT 1)"
                )
                file_columns = {
                    row[1] for row in db.execute("PRAGMA table_info(file_baselines)")
                }
                if "exists_now" not in file_columns:
                    db.execute(
                        "ALTER TABLE file_baselines ADD COLUMN exists_now INTEGER NOT NULL DEFAULT 1"
                    )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS download_seen (sha256 TEXT PRIMARY KEY, first_seen TEXT NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS numeric_samples (at TEXT NOT NULL, feature TEXT NOT NULL, value REAL NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS monitor_settings (key TEXT PRIMARY KEY,value TEXT NOT NULL)"
                )

    @contextmanager
    def _connect(self, isolation_level=None):
        with closing(
            sqlite3.connect(self.db_path, isolation_level=isolation_level)
        ) as db:
            yield db

    def save(self, finding):
        data = finding.as_dict() if isinstance(finding, Finding) else dict(finding)
        evidence_json = redact_secrets(
            json.dumps(data.get("evidence", {}), ensure_ascii=True, default=str)
        )
        if len(evidence_json) > 8000:
            evidence = {
                "truncated": True,
                "sha256": hashlib.sha256(evidence_json.encode()).hexdigest(),
            }
        else:
            evidence = json.loads(evidence_json)
        details = redact_secrets(str(data.get("details", "")))[:1500]
        at = data.get("timestamp") or now_utc()
        with closing(sqlite3.connect(self.db_path, isolation_level="IMMEDIATE")) as db:
            with db:
                row = db.execute(
                    "SELECT id FROM findings WHERE id=?", (data["id"],)
                ).fetchone()
                if row:
                    db.execute(
                        "UPDATE findings SET last_seen=?,occurrences=occurrences+1,severity=?,title=?,details=?,evidence=?,timestamp=? WHERE id=?",
                        (
                            at,
                            data["severity"],
                            redact_secrets(str(data["title"]))[:240],
                            details,
                            json.dumps(evidence, ensure_ascii=True),
                            at,
                            data["id"],
                        ),
                    )
                    return data["id"], False
                db.execute(
                    "INSERT INTO findings(id,source,rule,severity,title,details,evidence,timestamp,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (
                        data["id"],
                        data.get("source", "unknown"),
                        data.get("rule", "unknown"),
                        data["severity"],
                        redact_secrets(str(data["title"]))[:240],
                        details,
                        json.dumps(evidence, ensure_ascii=True),
                        at,
                        at,
                        at,
                    ),
                )
                return data["id"], True

    def get(self, finding_id):
        with closing(sqlite3.connect(self.db_path)) as db:
            db.row_factory = sqlite3.Row
            row = db.execute(
                "SELECT * FROM findings WHERE id=?", (finding_id,)
            ).fetchone()
        return dict(row) if row else None

    def list_findings(self, ids=None, statuses=("open",)):
        with closing(sqlite3.connect(self.db_path)) as db:
            db.row_factory = sqlite3.Row
            if ids is not None:
                if not ids:
                    return []
                marks = ",".join("?" for _ in ids)
                # Placeholder count is generated from a list; all evidence values remain bound parameters.
                rows = db.execute(
                    f"SELECT * FROM findings WHERE id IN ({marks}) ORDER BY severity DESC,first_seen",
                    tuple(ids),
                ).fetchall()  # nosec B608
            else:
                marks = ",".join("?" for _ in statuses)
                # Placeholder count is generated from a list; all status values remain bound parameters.
                rows = db.execute(
                    f"SELECT * FROM findings WHERE status IN ({marks}) ORDER BY first_seen",
                    tuple(statuses),
                ).fetchall()  # nosec B608
        output = []
        for row in rows:
            item = dict(row)
            try:
                item["evidence"] = json.loads(item["evidence"])
            except ValueError:
                item["evidence"] = {}
            output.append(item)
        return output

    def queue(self, finding_id, bucket):
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                db.execute(
                    "INSERT OR IGNORE INTO deliveries(finding_id,bucket,queued_at) VALUES(?,?,?)",
                    (finding_id, bucket, now_utc()),
                )

    def queued(self, bucket):
        with closing(sqlite3.connect(self.db_path)) as db:
            return [
                row[0]
                for row in db.execute(
                    "SELECT finding_id FROM deliveries WHERE bucket=? AND sent_at IS NULL ORDER BY queued_at",
                    (bucket,),
                ).fetchall()
            ]

    def mark_sent(self, ids, bucket):
        at = now_utc()
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                for finding_id in ids:
                    db.execute(
                        "UPDATE deliveries SET sent_at=? WHERE finding_id=? AND bucket=? AND sent_at IS NULL",
                        (at, finding_id, bucket),
                    )
                    db.execute(
                        "UPDATE findings SET last_alert=? WHERE id=?", (at, finding_id)
                    )

    def can_alert(self, finding_id, cooldown_hours, now=None):
        now = now or datetime.now(timezone.utc)
        row = self.get(finding_id)
        if not row or row["status"] in {"ignored", "acknowledged"}:
            return False
        with closing(sqlite3.connect(self.db_path)) as db:
            if db.execute(
                "SELECT 1 FROM ignored_patterns WHERE source=? AND rule=?",
                (row["source"], row["rule"]),
            ).fetchone():
                return False
        if row["snooze_until"] and datetime.fromisoformat(row["snooze_until"]) > now:
            return False
        if row["last_alert"]:
            last = datetime.fromisoformat(row["last_alert"])
            if (now - last).total_seconds() < cooldown_hours * 3600:
                return False
        return True

    def action(self, finding_id, action):
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                if action == "ack":
                    db.execute(
                        "UPDATE findings SET status='acknowledged' WHERE id=?",
                        (finding_id,),
                    )
                elif action == "snooze":
                    from datetime import timedelta

                    until = datetime.now(timezone.utc) + timedelta(hours=24)
                    db.execute(
                        "UPDATE findings SET snooze_until=? WHERE id=?",
                        (until.isoformat(), finding_id),
                    )
                elif action == "ignore":
                    db.execute(
                        "UPDATE findings SET status='ignored' WHERE id=?", (finding_id,)
                    )
                    row = db.execute(
                        "SELECT source,rule FROM findings WHERE id=?", (finding_id,)
                    ).fetchone()
                    if row:
                        db.execute(
                            "INSERT OR IGNORE INTO ignored_patterns(source,rule,ignored_at) VALUES(?,?,?)",
                            (row[0], row[1], now_utc()),
                        )
                elif action == "explain":
                    db.execute(
                        "UPDATE findings SET explain_requested=1 WHERE id=?",
                        (finding_id,),
                    )
                    db.execute(
                        "INSERT OR IGNORE INTO deliveries(finding_id,bucket,queued_at) VALUES(?,?,?)",
                        (finding_id, "daily", now_utc()),
                    )
                else:
                    raise ValueError("Unknown finding action.")

    def state(self):
        with closing(sqlite3.connect(self.db_path)) as db:
            row = db.execute(
                "SELECT value FROM monitor_control WHERE key='state'"
            ).fetchone()
        return row[0] if row else "running"

    def set_state(self, state):
        if state not in {"running", "paused", "stopped"}:
            raise ValueError("Invalid monitoring state.")
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                db.execute(
                    "INSERT OR REPLACE INTO monitor_control(key,value) VALUES('state',?)",
                    (state,),
                )

    def set_setting(self, key, value):
        allowed = {
            "QUIET_START",
            "QUIET_END",
            "ALERT_COOLDOWN_HOURS",
            "MAX_ALERTS_PER_HOUR",
        }
        if key not in allowed:
            raise ValueError("Unknown monitor setting.")
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                db.execute(
                    "INSERT OR REPLACE INTO monitor_settings(key,value) VALUES(?,?)",
                    (key, str(value)),
                )

    def get_setting(self, key, default=None):
        with closing(sqlite3.connect(self.db_path)) as db:
            row = db.execute(
                "SELECT value FROM monitor_settings WHERE key=?", (key,)
            ).fetchone()
        return row[0] if row else default

    def heartbeat(self, name="daemon", status="ok", detail=""):
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                db.execute(
                    "INSERT OR REPLACE INTO monitor_heartbeat(name,checked_at,status,detail) VALUES(?,?,?,?)",
                    (name, now_utc(), status, redact_secrets(detail)[:500]),
                )

    def get_heartbeat(self, name="daemon"):
        with closing(sqlite3.connect(self.db_path)) as db:
            row = db.execute(
                "SELECT checked_at,status,detail FROM monitor_heartbeat WHERE name=?",
                (name,),
            ).fetchone()
        return row

    def count_event(self, name):
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                db.execute(
                    "INSERT INTO monitor_counters(name,at) VALUES(?,?)",
                    (name, now_utc()),
                )

    def events_since(self, name, minutes):
        from datetime import timedelta

        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
        with closing(sqlite3.connect(self.db_path)) as db:
            return db.execute(
                "SELECT count(*) FROM monitor_counters WHERE name=? AND at>=?",
                (name, cutoff),
            ).fetchone()[0]
