"""Local retention and deliberate data wipe helpers for Aegis."""

import argparse
import os
import shutil
import sqlite3
import time
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DB_ENV = ("AEGIS_DB", "PHONE_API_DB", "FINDINGS_DB", "DASHBOARD_DB")


def _inside_root(path):
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = ROOT / candidate
    if candidate.is_symlink():
        return None
    resolved = candidate.resolve(strict=False)
    return resolved if resolved.is_relative_to(ROOT) else None


def cleanup_retained_data(days=None):
    """Prune short-lived operational rows; the tamper-evident action log is retained."""
    retention = max(
        1, int(days if days is not None else os.getenv("LOG_RETENTION_DAYS", "90"))
    )
    cutoff = int(time.time()) - retention * 86400
    cutoff_iso = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(cutoff))
    removed = {}
    db_candidates = {
        _inside_root(os.getenv("PHONE_API_DB", "data/phone_api.db")),
        _inside_root(os.getenv("AEGIS_DB", "aegis.db")),
    }
    for db_path in filter(None, db_candidates):
        if not db_path.is_file():
            continue
        try:
            with closing(sqlite3.connect(db_path, timeout=3)) as db:
                with db:
                    tables = {
                        row[0]
                        for row in db.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        )
                    }
                    counts = 0
                    statements = (
                        ("api_requests", "DELETE FROM api_requests WHERE at<?", cutoff),
                        ("api_nonces", "DELETE FROM api_nonces WHERE at<?", cutoff),
                        ("api_rate", "DELETE FROM api_rate WHERE at<?", cutoff),
                        (
                            "phone_notifications",
                            "DELETE FROM phone_notifications WHERE at<?",
                            cutoff_iso,
                        ),
                        (
                            "alert_sends",
                            "DELETE FROM alert_sends WHERE at<?",
                            cutoff_iso,
                        ),
                    )
                    for table, query, param in statements:
                        if table in tables:
                            counts += db.execute(query, (param,)).rowcount
                    removed[str(db_path.relative_to(ROOT))] = counts
        except sqlite3.Error:
            removed[str(db_path.relative_to(ROOT))] = (
                "database unavailable; no cleanup performed"
            )
    return removed


def wipe_data(confirm):
    """Delete only Aegis runtime data paths after an explicit exact-string confirmation."""
    if confirm != "WIPE-AEGIS-DATA":
        raise ValueError("Pass --confirm WIPE-AEGIS-DATA to wipe runtime data.")
    targets = [ROOT / "data" / "quarantine", ROOT / "data" / "screenshots"]
    for key, default in (
        ("AEGIS_DB", "aegis.db"),
        ("PHONE_API_DB", "data/phone_api.db"),
        ("FINDINGS_DB", "data/findings.db"),
        ("DASHBOARD_DB", "data/dashboard.db"),
    ):
        target = _inside_root(os.getenv(key, default))
        if target and target.suffix.lower() in {".db", ".sqlite", ".sqlite3"}:
            targets.append(target)
    deleted = []
    for target in dict.fromkeys(targets):
        resolved = _inside_root(target)
        if resolved is None or resolved == ROOT or resolved.is_symlink():
            raise ValueError("Refusing unsafe wipe target.")
        if resolved.is_dir():
            for child in resolved.iterdir():
                if child.is_symlink():
                    child.unlink(missing_ok=True)
                elif child.is_dir():
                    shutil.rmtree(child)
                else:
                    child.unlink(missing_ok=True)
            deleted.append(str(resolved.relative_to(ROOT)) + "/*")
        elif resolved.is_file():
            resolved.unlink()
            deleted.append(str(resolved.relative_to(ROOT)))
    return deleted


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser(
        "cleanup", help="Prune aged operational rows (keeps the action log)."
    )
    wipe = sub.add_parser(
        "wipe", help="Delete runtime databases and quarantined/screenshot files."
    )
    wipe.add_argument("--confirm", required=True)
    args = parser.parse_args()
    result = (
        cleanup_retained_data()
        if args.command == "cleanup"
        else wipe_data(args.confirm)
    )
    print(result)


if __name__ == "__main__":
    main()
