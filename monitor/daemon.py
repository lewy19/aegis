"""Standalone scheduler and Telegram sender for local read-only monitoring."""

import asyncio
import os
from datetime import datetime, timezone

from dotenv import load_dotenv
from telegram import Bot, InlineKeyboardButton, InlineKeyboardMarkup

from aegis.core.models.router import ModelRouter
from aegis.monitor.alerts import AlertManager
from aegis.monitor.findings import Finding, FindingsStore
from aegis.monitors import (
    account_signals,
    downloads,
    integrity,
    repo_hygiene,
    self_monitor,
    system_sanity,
)
from aegis.tools import notifications
from aegis.safety.action_log import ActionLog
from aegis.safety.token_limit import TokenLimiter


def _interval_minutes(name, default):
    try:
        return max(1, int(os.getenv(name, str(default))))
    except (TypeError, ValueError):
        return default


async def run_daemon():
    from apscheduler.schedulers.asyncio import AsyncIOScheduler

    load_dotenv()
    store = FindingsStore()
    if store.state() == "stopped":
        print(
            "Aegis monitoring is stopped. Set it to running and restart the daemon to resume.",
            flush=True,
        )
        return
    alerts = AlertManager(store)
    action_log = ActionLog(os.getenv("AEGIS_DB", "aegis.db"))
    limiter = TokenLimiter(
        action_log.db_path, int(os.getenv("DAILY_TOKEN_LIMIT", "50000"))
    )
    model = ModelRouter(action_log, limiter)
    bot = Bot(os.environ["TELEGRAM_BOT_TOKEN"])
    chat_id = int(os.environ["ALLOWED_USER_ID"])
    await bot.initialize()

    async def sender(text, keyboard=None):
        markup = None
        if keyboard:
            markup = InlineKeyboardMarkup(
                [
                    [
                        InlineKeyboardButton(
                            item["text"], callback_data=item["callback_data"]
                        )
                        for item in row
                    ]
                    for row in keyboard
                ]
            )
        await bot.send_message(chat_id=chat_id, text=text[:3900], reply_markup=markup)

    async def ingest(finding, only_new=False):
        _, is_new = store.save(finding)
        if is_new or not only_new:
            try:
                saved = store.get(finding.id) or {}
                first_chain_alert = (
                    finding.rule == "action_log_chain_broken"
                    and not saved.get("last_alert")
                )
                await alerts.route(
                    finding,
                    sender,
                    bypass_quiet=first_chain_alert,
                    bypass_cooldown=first_chain_alert,
                )
            except Exception as exc:
                store.queue(finding.id, "daily")
                print(
                    f"Alert delivery failed ({type(exc).__name__}); queued for digest.",
                    flush=True,
                )
        return is_new

    async def run_plugin(name, function, only_new=False):
        if store.state() != "running":
            store.heartbeat(name, store.state(), "Monitoring is not running.")
            return
        try:
            findings = await asyncio.to_thread(function)
            for finding in findings:
                await ingest(
                    finding,
                    only_new=only_new and not finding.rule.startswith("monitor_error:"),
                )
            store.heartbeat(
                name, "ok", f"Completed at {datetime.now(timezone.utc).isoformat()}"
            )
            store.count_event("check:" + name)
            store.heartbeat("daemon", "ok", name)
        except Exception as exc:
            failure = Finding(
                name,
                "monitor_error:" + name,
                "high",
                f"{name} monitor failed",
                "The monitor crashed; its coverage is reduced until it is working again.",
                {"error_type": type(exc).__name__},
                identity=[name, type(exc).__name__],
            )
            await ingest(failure)
            store.heartbeat(name, "error", type(exc).__name__)
            store.heartbeat("daemon", "error", name)
            print(f"Monitor {name} failed: {type(exc).__name__}", flush=True)

    integrity_observer, integrity_queue = integrity.start_observer(
        integrity.watched_paths()
    )
    downloads_root = downloads.downloads_path()
    if downloads_root.is_dir():
        download_observer, download_queue = integrity.start_observer([downloads_root])
    else:
        download_observer, download_queue = None, None
        # An absent default Downloads folder is surfaced instead of silently disabling this monitor.
        await ingest(
            Finding(
                "downloads",
                "downloads_folder_missing",
                "medium",
                "Downloads folder is unavailable",
                "The configured Downloads folder does not exist, so new-file scans are not active.",
                {"configured_path": str(downloads_root)},
                identity=[str(downloads_root), "missing"],
            )
        )

    async def integrity_job():
        if store.state() == "running":
            integrity_queue.drain()  # Event-triggered paths are coalesced; scan rechecks the full configured roots.
            await run_plugin("file_integrity", lambda: integrity.scan_integrity(store))

    async def download_job():
        if store.state() != "running" or not download_queue:
            return
        for path in download_queue.drain()[:100]:

            async def one(path=path):
                return await asyncio.to_thread(downloads.scan_download, path, store)

            try:
                for finding in await one():
                    await ingest(finding)
            except FileNotFoundError:
                continue
            except Exception as exc:
                finding = Finding(
                    "downloads",
                    "monitor_error:downloads",
                    "high",
                    "Downloads monitor failed",
                    "A new download could not be checked.",
                    {"error_type": type(exc).__name__},
                    identity=["downloads", type(exc).__name__],
                )
                await ingest(finding)
        store.heartbeat("downloads", "ok", "Watchdog queue checked")
        store.heartbeat("daemon", "ok", "downloads")

    async def flush_daily():
        if store.state() != "running":
            return
        await alerts.flush_deferred_urgent(sender)
        await alerts.send_digest("daily", sender, model, limiter)

    async def weekly_digest():
        if store.state() != "running":
            return
        sent = await alerts.send_digest("weekly", sender, model, limiter)
        if sent == 0 and store.state() == "running":
            from datetime import timedelta

            since = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
            with store._connect() as db:
                checks = db.execute(
                    "SELECT count(*) FROM monitor_counters WHERE name LIKE 'check:%' AND at>=?",
                    (since,),
                ).fetchone()[0]
                findings_count = db.execute(
                    "SELECT count(*) FROM findings WHERE first_seen>=?", (since,)
                ).fetchone()[0]
            await alerts.heartbeat_message(sender, checks, findings_count)
        store.heartbeat("daemon", "ok", "weekly digest/heartbeat")

    async def repo_job():
        await run_plugin("repo_hygiene", repo_hygiene.scan_repositories, only_new=True)

    async def system_job():
        await run_plugin("system_sanity", lambda: system_sanity.check_system(store))

    async def account_job():
        await run_plugin("account_signals", account_signals.scan_account_signals)

    async def send_pending_anchors():
        for anchor in await asyncio.to_thread(action_log.pending_anchors):
            message = (
                f"Aegis log anchor #{anchor['anchor_id']}: row {anchor['last_row_id']}, "
                f"hash {anchor['last_row_hash'][:16]}... full hash in file"
            )
            try:
                await sender(message, None)
            except Exception as exc:
                print(
                    f"Log anchor delivery unavailable ({type(exc).__name__}); it will retry.",
                    flush=True,
                )
                continue
            await asyncio.to_thread(
                action_log.mark_anchor_delivered, anchor["anchor_id"]
            )

    async def self_job():
        if store.state() != "running":
            store.heartbeat("self_monitor", store.state(), "Monitoring is not running.")
            return
        try:
            findings = await asyncio.to_thread(
                self_monitor.check_self, store, action_log.db_path
            )
            chain_broken = any(
                item.rule == "action_log_chain_broken" for item in findings
            )
            for finding in findings:
                await ingest(finding)
            if not chain_broken:
                try:
                    await asyncio.to_thread(action_log.anchor_if_due)
                except Exception as exc:
                    await ingest(
                        Finding(
                            "self_monitor",
                            "action_log_anchor_failed",
                            "critical",
                            "Action log anchor could not be written",
                            "Aegis could not create or verify the external action log anchor.",
                            {"error_type": type(exc).__name__},
                            identity=["action-log-anchor-failed", type(exc).__name__],
                        )
                    )
            await send_pending_anchors()
            store.heartbeat(
                "self_monitor",
                "ok",
                f"Completed at {datetime.now(timezone.utc).isoformat()}",
            )
            store.count_event("check:self_monitor")
            store.heartbeat("daemon", "ok", "self_monitor")
        except Exception as exc:
            failure = Finding(
                "self_monitor",
                "monitor_error:self_monitor",
                "critical",
                "Action log self-monitor failed",
                "The action log could not be verified or anchored; coverage is reduced until this is fixed.",
                {"error_type": type(exc).__name__},
                identity=["action-log-self-monitor-failed", type(exc).__name__],
            )
            await ingest(failure)
            store.heartbeat("self_monitor", "error", type(exc).__name__)
            store.heartbeat("daemon", "error", "self_monitor")
            print(f"Self-monitor failed: {type(exc).__name__}", flush=True)

    async def phone_notification_digest():
        if (
            store.state() != "running"
            or os.getenv("NOTIFICATIONS_ENABLED", "false").lower() != "true"
        ):
            return
        try:
            findings = await asyncio.to_thread(
                notifications.security_findings, action_log.db_path
            )
            for finding in findings:
                await ingest(finding)
            summary = await asyncio.to_thread(
                notifications.daily_summary, action_log.db_path
            )
            await sender(
                ("Daily allowed phone notification summary:\n" + summary)[:3900], None
            )
            store.heartbeat("phone_notifications", "ok", "Daily filtered summary sent")
        except Exception as exc:
            failure = Finding(
                "phone_notifications",
                "monitor_error:phone_notifications",
                "medium",
                "Phone notification summary failed",
                "Filtered notifications could not be summarized or checked for links.",
                {"error_type": type(exc).__name__},
                identity=["phone-notifications-error", type(exc).__name__],
            )
            await ingest(failure)
            store.heartbeat("phone_notifications", "error", type(exc).__name__)

    async def flush_urgent():
        if store.state() == "running":
            await alerts.flush_deferred_urgent(sender)

    scheduler = AsyncIOScheduler(
        timezone=os.getenv("TZ") or datetime.now().astimezone().tzinfo
    )
    scheduler.add_job(
        repo_job,
        "cron",
        hour=int(os.getenv("REPO_SCAN_HOUR", "3")),
        minute=0,
        id="repo_hygiene",
        max_instances=1,
        coalesce=True,
    )
    scheduler.add_job(
        integrity_job,
        "interval",
        minutes=max(1, int(os.getenv("INTEGRITY_INTERVAL_MINUTES", "5"))),
        id="integrity",
        max_instances=1,
        coalesce=True,
    )
    scheduler.add_job(
        download_job,
        "interval",
        seconds=30,
        id="downloads",
        max_instances=1,
        coalesce=True,
    )
    scheduler.add_job(
        system_job,
        "interval",
        minutes=max(1, int(os.getenv("SYSTEM_CHECK_INTERVAL_MINUTES", "5"))),
        id="system_sanity",
        max_instances=1,
        coalesce=True,
    )
    scheduler.add_job(
        account_job,
        "interval",
        minutes=max(15, int(os.getenv("ACCOUNT_CHECK_INTERVAL_MINUTES", "60"))),
        id="account_signals",
        max_instances=1,
        coalesce=True,
    )
    scheduler.add_job(
        self_job,
        "interval",
        minutes=_interval_minutes("LOG_VERIFY_INTERVAL_MINUTES", 30),
        id="self_monitor",
        max_instances=1,
        coalesce=True,
    )
    scheduler.add_job(
        flush_daily,
        "cron",
        hour=int(os.getenv("DAILY_DIGEST_HOUR", "18")),
        minute=0,
        id="daily_digest",
    )
    scheduler.add_job(
        phone_notification_digest,
        "cron",
        hour=int(os.getenv("PHONE_NOTIFICATION_DIGEST_HOUR", "20")),
        minute=0,
        id="phone_notification_digest",
    )
    scheduler.add_job(
        weekly_digest,
        "cron",
        day_of_week="sun",
        hour=int(os.getenv("WEEKLY_DIGEST_HOUR", "18")),
        minute=0,
        id="weekly_digest",
    )
    scheduler.add_job(flush_urgent, "interval", minutes=5, id="urgent_flush")
    scheduler.add_job(
        lambda: store.heartbeat("daemon", "ok", "scheduler alive"),
        "interval",
        minutes=1,
        id="heartbeat",
    )
    await self_job()
    scheduler.start()
    print(
        "Aegis monitor daemon started. Use /pause_monitoring for a reversible pause or /stop to shut it down.",
        flush=True,
    )
    stop_requested = asyncio.Event()

    async def watch_stop_state():
        while store.state() != "stopped":
            await asyncio.sleep(1)
        model.stop()
        stop_requested.set()

    stop_watcher = asyncio.create_task(watch_stop_state())
    try:
        await stop_requested.wait()
    finally:
        stop_watcher.cancel()
        scheduler.shutdown(wait=False)
        integrity_observer.stop()
        if download_observer:
            download_observer.stop()
        if integrity_observer.is_alive():
            integrity_observer.join(timeout=5)
        if download_observer and download_observer.is_alive():
            download_observer.join(timeout=5)
        model.stop()
        await bot.shutdown()


def main():
    asyncio.run(run_daemon())


if __name__ == "__main__":
    main()
