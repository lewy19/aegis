import sqlite3
from datetime import date


class TokenLimiter:
    def __init__(self, db_path: str, daily_limit: int):
        self.db_path, self.daily_limit = db_path, daily_limit
        with sqlite3.connect(db_path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS token_usage (day TEXT PRIMARY KEY, total INTEGER NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS send_usage (day TEXT PRIMARY KEY, total INTEGER NOT NULL)")

    def used_today(self) -> int:
        with sqlite3.connect(self.db_path) as db:
            row = db.execute("SELECT total FROM token_usage WHERE day=?", (date.today().isoformat(),)).fetchone()
        return row[0] if row else 0

    def can_start(self) -> bool:
        return self.used_today() < self.daily_limit

    def record(self, usage) -> None:
        if usage is None: return
        count = int(getattr(usage, "input_tokens", 0)) + int(getattr(usage, "output_tokens", 0))
        with sqlite3.connect(self.db_path) as db:
            db.execute("INSERT INTO token_usage(day,total) VALUES(?,?) ON CONFLICT(day) DO UPDATE SET total=total+excluded.total",
                       (date.today().isoformat(), count))

    def sent_today(self) -> int:
        with sqlite3.connect(self.db_path) as db:
            row = db.execute("SELECT total FROM send_usage WHERE day=?", (date.today().isoformat(),)).fetchone()
        return row[0] if row else 0

    def record_send(self) -> None:
        with sqlite3.connect(self.db_path) as db:
            db.execute("INSERT INTO send_usage(day,total) VALUES(?,1) ON CONFLICT(day) DO UPDATE SET total=total+1",
                       (date.today().isoformat(),))

    def reserve_send(self, daily_limit: int) -> bool:
        """Atomically reserve one daily send slot, including concurrent approvals."""
        with sqlite3.connect(self.db_path, isolation_level="IMMEDIATE") as db:
            row = db.execute("SELECT total FROM send_usage WHERE day=?", (date.today().isoformat(),)).fetchone()
            if row and row[0] >= daily_limit: return False
            db.execute("INSERT INTO send_usage(day,total) VALUES(?,1) ON CONFLICT(day) DO UPDATE SET total=total+1",
                       (date.today().isoformat(),))
            return True
