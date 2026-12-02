"""VirusTotal reputation lookups with SQLite caching and conservative rate limits."""

import base64
import json
import os
import sqlite3
import threading
import time

_lock = threading.Lock()


def _db():
    return os.getenv("AEGIS_DB", "aegis.db")


def _cache_get(kind, key):
    with sqlite3.connect(_db()) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS vt_cache(kind TEXT, cache_key TEXT, fetched REAL, payload TEXT, PRIMARY KEY(kind,cache_key))"
        )
        row = db.execute(
            "SELECT fetched,payload FROM vt_cache WHERE kind=? AND cache_key=?",
            (kind, key),
        ).fetchone()
    if row and time.time() - row[0] < 86400:
        try:
            return json.loads(row[1])
        except json.JSONDecodeError:
            pass
    return None


def _api_get(kind, key):
    cached = _cache_get(kind, key)
    if cached is not None:
        return cached
    api_key = os.getenv("VT_API_KEY")
    if not api_key:
        return None
    rpm = max(1, int(os.getenv("VT_REQUESTS_PER_MINUTE", "4")))
    daily = max(1, int(os.getenv("VT_DAILY_LIMIT", "500")))
    with _lock:
        # SQLite acts as the cross-process request queue and daily quota counter.
        for _ in range(2):
            now = time.time()
            with sqlite3.connect(_db(), isolation_level="IMMEDIATE") as db:
                db.execute("CREATE TABLE IF NOT EXISTS vt_requests(at REAL NOT NULL)")
                db.execute("DELETE FROM vt_requests WHERE at<?", (now - 86400,))
                day_count = db.execute(
                    "SELECT count(*) FROM vt_requests WHERE at>=?", (now - 86400,)
                ).fetchone()[0]
                if day_count >= daily:
                    return None
                latest = db.execute(
                    "SELECT at FROM vt_requests WHERE at>=? ORDER BY at", (now - 60,)
                ).fetchall()
                if len(latest) >= rpm:
                    delay = max(0.1, 60 - (now - latest[0][0]))
                else:
                    delay = 0
                    db.execute("INSERT INTO vt_requests(at) VALUES(?)", (now,))
            if delay:
                time.sleep(min(delay, 60))
                continue
            try:
                import requests

                response = requests.get(
                    f"https://www.virustotal.com/api/v3/{kind}/{key}",
                    headers={"x-apikey": api_key},
                    timeout=20,
                )
                if response.status_code == 429:
                    time.sleep(
                        min(float(response.headers.get("Retry-After", "15")), 60)
                    )
                    continue
                if response.status_code == 404:
                    return None
                response.raise_for_status()
                payload = response.json()
                with sqlite3.connect(_db()) as db:
                    db.execute(
                        "INSERT OR REPLACE INTO vt_cache(kind,cache_key,fetched,payload) VALUES(?,?,?,?)",
                        (kind, key, time.time(), json.dumps(payload)),
                    )
                return payload
            except Exception:
                # Avoid returning exceptions that could include request details or credentials.
                return None
    return None


def file_report(sha256):
    return _api_get("files", sha256)


def url_report(url):
    identifier = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    return _api_get("urls", identifier)


def domain_report(domain):
    return _api_get("domains", domain)


def report_summary(payload):
    if not payload:
        return {"available": False, "malicious": 0, "suspicious": 0, "vendors": []}
    attrs = payload.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    results = attrs.get("last_analysis_results", {})
    vendors = [
        name
        for name, item in results.items()
        if item.get("category") in {"malicious", "suspicious"}
    ]
    return {
        "available": True,
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "vendors": vendors[:8],
    }


def url_identifier(url):
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
