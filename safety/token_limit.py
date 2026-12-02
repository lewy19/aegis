import sqlite3
from contextlib import closing
from datetime import date


class TokenLimiter:
    def __init__(self, db_path: str, daily_limit: int):
        self.db_path, self.daily_limit = db_path, daily_limit
        with closing(sqlite3.connect(db_path)) as db:
            with db:
                db.execute(
                    "CREATE TABLE IF NOT EXISTS token_usage (day TEXT PRIMARY KEY, total INTEGER NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS send_usage (day TEXT PRIMARY KEY, total INTEGER NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS token_usage_by_tool (day TEXT NOT NULL, tool TEXT NOT NULL, total INTEGER NOT NULL, PRIMARY KEY(day,tool))"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS image_usage (day TEXT PRIMARY KEY, total INTEGER NOT NULL)"
                )

    def used_today(self) -> int:
        with closing(sqlite3.connect(self.db_path)) as db:
            row = db.execute(
                "SELECT total FROM token_usage WHERE day=?", (date.today().isoformat(),)
            ).fetchone()
        return row[0] if row else 0

    def can_start(self) -> bool:
        return self.used_today() < self.daily_limit

    def images_today(self) -> int:
        with closing(sqlite3.connect(self.db_path)) as db:
            row = db.execute(
                "SELECT total FROM image_usage WHERE day=?", (date.today().isoformat(),)
            ).fetchone()
        return row[0] if row else 0

    def reserve_image(self, daily_limit: int) -> bool:
        with closing(sqlite3.connect(self.db_path, isolation_level="IMMEDIATE")) as db:
            with db:
                row = db.execute(
                    "SELECT total FROM image_usage WHERE day=?",
                    (date.today().isoformat(),),
                ).fetchone()
                if row and row[0] >= daily_limit:
                    return False
                db.execute(
                    "INSERT INTO image_usage(day,total) VALUES(?,1) ON CONFLICT(day) DO UPDATE SET total=total+1",
                    (date.today().isoformat(),),
                )
        return True

    def record(self, usage, tool="agent") -> None:
        if usage is None:
            return
        count = (
            int(getattr(usage, "input_tokens", 0))
            + int(getattr(usage, "output_tokens", 0))
            + int(getattr(usage, "cache_read_input_tokens", 0))
            + int(getattr(usage, "cache_creation_input_tokens", 0))
        )
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                db.execute(
                    "INSERT INTO token_usage(day,total) VALUES(?,?) ON CONFLICT(day) DO UPDATE SET total=total+excluded.total",
                    (date.today().isoformat(), count),
                )
                db.execute(
                    "INSERT INTO token_usage_by_tool(day,tool,total) VALUES(?,?,?) ON CONFLICT(day,tool) DO UPDATE SET total=total+excluded.total",
                    (date.today().isoformat(), str(tool)[:100], count),
                )

    def sent_today(self) -> int:
        with closing(sqlite3.connect(self.db_path)) as db:
            row = db.execute(
                "SELECT total FROM send_usage WHERE day=?", (date.today().isoformat(),)
            ).fetchone()
        return row[0] if row else 0

    def record_send(self) -> None:
        with closing(sqlite3.connect(self.db_path)) as db:
            with db:
                db.execute(
                    "INSERT INTO send_usage(day,total) VALUES(?,1) ON CONFLICT(day) DO UPDATE SET total=total+1",
                    (date.today().isoformat(),),
                )

    def reserve_send(self, daily_limit: int) -> bool:
        """Atomically reserve one daily send slot, including concurrent approvals."""
        with closing(sqlite3.connect(self.db_path, isolation_level="IMMEDIATE")) as db:
            with db:
                row = db.execute(
                    "SELECT total FROM send_usage WHERE day=?",
                    (date.today().isoformat(),),
                ).fetchone()
                if row and row[0] >= daily_limit:
                    return False
                db.execute(
                    "INSERT INTO send_usage(day,total) VALUES(?,1) ON CONFLICT(day) DO UPDATE SET total=total+1",
                    (date.today().isoformat(),),
                )
            return True
