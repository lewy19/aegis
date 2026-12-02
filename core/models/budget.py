"""Persistent per-tier token counts and estimated daily cloud spend."""

import os
import sqlite3
from contextlib import closing
from datetime import date
from pathlib import Path

import yaml


class ModelBudget:
    def __init__(self, db_path, config_path=None):
        self.db_path = str(db_path)
        self.config_path = Path(
            config_path
            or Path(__file__).resolve().parents[2] / "config" / "prices.yaml"
        )
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS model_usage (
                day TEXT NOT NULL, tier TEXT NOT NULL, model TEXT NOT NULL,
                input_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL,
                cached_tokens INTEGER NOT NULL, cache_creation_tokens INTEGER NOT NULL DEFAULT 0,
                cost_usd REAL NOT NULL, PRIMARY KEY(day,tier,model))""")
            columns = {row[1] for row in db.execute("PRAGMA table_info(model_usage)")}
            if "cache_creation_tokens" not in columns:
                db.execute(
                    "ALTER TABLE model_usage ADD COLUMN cache_creation_tokens INTEGER NOT NULL DEFAULT 0"
                )
            db.execute("""CREATE TABLE IF NOT EXISTS model_batch_reservations (
                batch_id TEXT PRIMARY KEY, day TEXT NOT NULL, tier TEXT NOT NULL, model TEXT NOT NULL,
                input_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL, cost_usd REAL NOT NULL,
                status TEXT NOT NULL)""")

    def _prices(self):
        try:
            data = yaml.safe_load(self.config_path.read_text(encoding="utf-8")) or {}
            return {
                os.path.expandvars(str(model)).strip(): price
                for model, price in data.get("models", {}).items()
                if os.path.expandvars(str(model)).strip() and isinstance(price, dict)
            }
        except (OSError, ValueError, TypeError):
            return {}

    def cost(
        self,
        model,
        input_tokens,
        output_tokens,
        cached_tokens=0,
        cache_creation_tokens=0,
    ):
        price = self._prices().get(model)
        if not isinstance(price, dict):
            return None
        cached_tokens = max(0, int(cached_tokens))
        creation_tokens = max(0, int(cache_creation_tokens))
        # Claude reports uncached, cache-read, and cache-write tokens separately.
        ordinary_input = max(0, int(input_tokens))
        return (
            ordinary_input * float(price.get("input_per_million_usd", 0))
            + cached_tokens * float(price.get("cached_input_per_million_usd", 0))
            + creation_tokens
            * float(
                price.get(
                    "cache_creation_input_per_million_usd",
                    price.get("input_per_million_usd", 0),
                )
            )
            + int(output_tokens) * float(price.get("output_per_million_usd", 0))
        ) / 1_000_000

    def record(
        self,
        tier,
        model,
        input_tokens,
        output_tokens,
        cached_tokens=0,
        cache_creation_tokens=0,
    ):
        cost = self.cost(
            model, input_tokens, output_tokens, cached_tokens, cache_creation_tokens
        )
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute(
                """INSERT INTO model_usage
                (day,tier,model,input_tokens,output_tokens,cached_tokens,cache_creation_tokens,cost_usd)
                VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(day,tier,model) DO UPDATE SET
                input_tokens=input_tokens+excluded.input_tokens,
                output_tokens=output_tokens+excluded.output_tokens,
                cached_tokens=cached_tokens+excluded.cached_tokens,
                cache_creation_tokens=cache_creation_tokens+excluded.cache_creation_tokens,
                cost_usd=cost_usd+excluded.cost_usd""",
                (
                    date.today().isoformat(),
                    tier,
                    model,
                    int(input_tokens),
                    int(output_tokens),
                    int(cached_tokens),
                    int(cache_creation_tokens),
                    float(cost or 0.0),
                ),
            )
        return cost

    def usage(self, day=None):
        with closing(sqlite3.connect(self.db_path)) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                "SELECT * FROM model_usage WHERE day=? ORDER BY tier,model",
                (day or date.today().isoformat(),),
            ).fetchall()
        return [dict(row) for row in rows]

    def totals(self):
        data = self.usage()
        prices = self._prices()
        missing_price = any(
            row["tier"] != "local" and row["model"] not in prices for row in data
        )
        with closing(sqlite3.connect(self.db_path)) as db:
            reserved = db.execute(
                "SELECT COALESCE(SUM(input_tokens+output_tokens),0),COALESCE(SUM(cost_usd),0) "
                "FROM model_batch_reservations WHERE day=? AND status='pending'",
                (date.today().isoformat(),),
            ).fetchone()
        return {
            "day": date.today().isoformat(),
            "tiers": data,
            "tokens": sum(
                row["input_tokens"]
                + row["output_tokens"]
                + row["cached_tokens"]
                + row["cache_creation_tokens"]
                for row in data
            )
            + reserved[0],
            "reserved_tokens": reserved[0],
            "estimated_cost_usd": sum(row["cost_usd"] for row in data) + reserved[1],
            "reserved_cost_usd": reserved[1],
            "cost_estimate_available": bool(prices) and not missing_price,
        }

    def budget(self, tier):
        default_limits = {
            "fast": 100_000,
            "standard": 50_000,
            "strong": 30_000,
            "local": 100_000,
        }
        env = "DAILY_TOKEN_LIMIT_" + tier.upper()
        rows = self.usage()
        used = sum(
            row["input_tokens"]
            + row["output_tokens"]
            + row["cached_tokens"]
            + row["cache_creation_tokens"]
            for row in rows
            if row["tier"] == tier
        )
        with closing(sqlite3.connect(self.db_path)) as db:
            reserved_tokens, reserved_cost = db.execute(
                "SELECT COALESCE(SUM(input_tokens+output_tokens),0),COALESCE(SUM(cost_usd),0) "
                "FROM model_batch_reservations WHERE day=? AND tier=? AND status='pending'",
                (date.today().isoformat(), tier),
            ).fetchone()
            all_reserved_cost = db.execute(
                "SELECT COALESCE(SUM(cost_usd),0) FROM model_batch_reservations WHERE day=? AND status='pending'",
                (date.today().isoformat(),),
            ).fetchone()[0]
        used += reserved_tokens
        limit = int(os.getenv(env, default_limits.get(tier, 0)))
        # The dollar cap applies across all cloud tiers for the day.
        cost_used = (
            sum(row["cost_usd"] for row in rows if row["tier"] != "local")
            + all_reserved_cost
        )
        cost_limit = float(os.getenv("DAILY_COST_LIMIT_USD", "5"))
        cost_blocked = tier != "local" and cost_used >= cost_limit
        blocked = used >= limit or cost_blocked
        token_warning = used >= limit * 0.8 and used < limit
        cost_warning = (
            tier != "local" and cost_used >= cost_limit * 0.8 and cost_used < cost_limit
        )
        warning = token_warning or cost_warning
        return {
            "tier": tier,
            "tokens_used": used,
            "token_limit": limit,
            "cost_used_usd": cost_used,
            "cost_limit_usd": cost_limit,
            "warning": warning,
            "token_warning": token_warning,
            "cost_warning": cost_warning,
            "blocked": blocked,
        }

    def reserve_batch(self, batch_id, tier, model, input_tokens, output_tokens):
        cost = self.cost(model, input_tokens, output_tokens)
        if cost is None:
            return False
        cost *= 0.5  # Anthropic's Batch API applies its documented 50% token discount.
        current = self.budget(tier)
        if (
            current["tokens_used"] + int(input_tokens) + int(output_tokens)
            >= current["token_limit"]
            or current["cost_used_usd"] + cost >= current["cost_limit_usd"]
        ):
            return False
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute(
                "INSERT INTO model_batch_reservations VALUES(?,?,?,?,?,?,?, 'pending')",
                (
                    batch_id,
                    date.today().isoformat(),
                    tier,
                    model,
                    int(input_tokens),
                    int(output_tokens),
                    float(cost),
                ),
            )
        return True

    def finish_batch(self, batch_id, usage_rows, failed=False):
        with closing(sqlite3.connect(self.db_path)) as db, db:
            reservation = db.execute(
                "SELECT day,tier,model,status FROM model_batch_reservations WHERE batch_id=?",
                (batch_id,),
            ).fetchone()
            if not reservation or reservation[3] != "pending":
                return False
            day, tier, model, _ = reservation
            for usage in usage_rows:
                input_tokens = int(usage.get("input_tokens", 0))
                output_tokens = int(usage.get("output_tokens", 0))
                cached = int(usage.get("cache_read_input_tokens", 0))
                created = int(usage.get("cache_creation_input_tokens", 0))
                cost = (
                    self.cost(model, input_tokens, output_tokens, cached, created)
                    or 0.0
                ) * 0.5
                db.execute(
                    """INSERT INTO model_usage
                    (day,tier,model,input_tokens,output_tokens,cached_tokens,cache_creation_tokens,cost_usd)
                    VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(day,tier,model) DO UPDATE SET
                    input_tokens=input_tokens+excluded.input_tokens, output_tokens=output_tokens+excluded.output_tokens,
                    cached_tokens=cached_tokens+excluded.cached_tokens,
                    cache_creation_tokens=cache_creation_tokens+excluded.cache_creation_tokens,
                    cost_usd=cost_usd+excluded.cost_usd""",
                    (
                        day,
                        tier,
                        model,
                        input_tokens,
                        output_tokens,
                        cached,
                        created,
                        cost,
                    ),
                )
            db.execute(
                "UPDATE model_batch_reservations SET status=? WHERE batch_id=?",
                ("failed" if failed else "completed", batch_id),
            )
        return True

    def rename_batch(self, old_id, new_id):
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute(
                "UPDATE model_batch_reservations SET batch_id=? WHERE batch_id=? AND status='pending'",
                (new_id, old_id),
            )

    def has_pending_batch(self, batch_id):
        with closing(sqlite3.connect(self.db_path)) as db:
            return (
                db.execute(
                    "SELECT 1 FROM model_batch_reservations WHERE batch_id=? AND status='pending'",
                    (batch_id,),
                ).fetchone()
                is not None
            )

    def pending_batches(self):
        with closing(sqlite3.connect(self.db_path)) as db:
            rows = db.execute(
                "SELECT batch_id,tier,model FROM model_batch_reservations WHERE status='pending'"
            ).fetchall()
        return [{"batch_id": row[0], "tier": row[1], "model": row[2]} for row in rows]
