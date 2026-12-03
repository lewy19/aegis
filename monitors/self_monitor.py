"""Rule-based checks for action-log integrity, rejection bursts, usage, and access failures."""

import os
import sqlite3
from contextlib import closing
from datetime import date, datetime, timedelta, timezone

from aegis.monitor.findings import Finding

KNOWN_TOOLS = {
    "gitleaks_scan",
    "semgrep_scan",
    "list_unread",
    "read_email",
    "search_email",
    "list_events",
    "find_free_time",
    "scan_file",
    "scan_url",
    "check_email_security",
    "audit_dependencies",
    "update_signatures",
    "create_draft",
    "send_email",
    "create_event",
    "update_event",
    "delete_event",
    "sandbox_analysis",
    "repo_hygiene",
    "file_integrity",
    "downloads",
    "system_sanity",
    "account_signals",
}
KNOWN_TOOLS |= {
    "android_audit",
    "android_audit_command",
    "android_pull_apk",
    "rotate_phone_token",
    "phone_api_request",
}


def check_self(store, action_db=None):
    path = action_db or os.getenv("AEGIS_DB", "aegis.db")
    if not os.path.exists(path):
        return [_action_log_failure(None, "verification error")]
    findings = []
    verification = _verify_action_chain(path)
    if not verification["ok"]:
        findings.append(
            _action_log_failure(
                verification.get("first_bad_id"), verification.get("reason")
            )
        )
    try:
        with closing(sqlite3.connect(path)) as db:
            columns = {row[1] for row in db.execute("PRAGMA table_info(actions)")}
            if not columns:
                if verification["ok"]:
                    findings.append(_action_log_failure(None, "verification error"))
                return findings
            cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
            rows = db.execute(
                "SELECT id,tool,result FROM actions WHERE at>=? ORDER BY id DESC LIMIT 1000",
                (cutoff,),
            ).fetchall()
            for row_id, tool, result in rows:
                if tool not in KNOWN_TOOLS and not str(tool).startswith(
                    (
                        "monitor_error:",
                        "pip-audit:",
                        "npm-audit:",
                        "semgrep:",
                        "gitleaks:",
                    )
                ):
                    findings.append(
                        Finding(
                            "self_monitor",
                            "unexpected_tool",
                            "high",
                            "Unexpected tool call in action log",
                            "The action log contains a tool name not in the configured Aegis tool set.",
                            {"action_id": row_id, "tool": str(tool)[:120]},
                            identity=[row_id, tool],
                        )
                    )
            rejected = sum("rejected by user" in str(row[2]).lower() for row in rows)
            threshold = max(2, int(os.getenv("REJECTION_ALERT_THRESHOLD", "5")))
            if rejected >= threshold:
                findings.append(
                    Finding(
                        "self_monitor",
                        "approval_rejection_burst",
                        "medium",
                        "Repeated approval rejections",
                        "Several actions were rejected recently. Check for an unexpected or malfunctioning workflow.",
                        {"rejections_last_hour": rejected},
                        identity=["rejections", cutoff[:13], rejected // threshold],
                    )
                )
            if "token_usage" in {
                row[0]
                for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }:
                token = db.execute(
                    "SELECT total FROM token_usage WHERE day=?",
                    (date.today().isoformat(),),
                ).fetchone()
                used = int(token[0]) if token else 0
                spike = max(1, int(os.getenv("TOKEN_SPIKE_THRESHOLD", "20000")))
                if used >= spike:
                    findings.append(
                        Finding(
                            "self_monitor",
                            "token_usage_spike",
                            "medium",
                            "Daily token usage is unusually high",
                            "The configured token spike threshold was reached.",
                            {"tokens_today": used, "threshold": spike},
                            ["token-spike", date.today().isoformat(), used // spike],
                        )
                    )
    except sqlite3.Error:
        if verification["ok"]:
            findings.append(_action_log_failure(None, "verification error"))
    unauthorized = store.events_since(
        "telegram_unauthorized",
        max(1, int(os.getenv("TELEGRAM_FAILURE_WINDOW_MINUTES", "10"))),
    )
    threshold = max(1, int(os.getenv("TELEGRAM_FAILURE_THRESHOLD", "10")))
    if unauthorized >= threshold:
        findings.append(
            Finding(
                "self_monitor",
                "telegram_user_check_failures",
                "medium",
                "Repeated Telegram access checks failed",
                "Aegis ignored multiple Telegram updates from accounts other than its configured owner.",
                {
                    "failed_checks": unauthorized,
                    "window_minutes": int(
                        os.getenv("TELEGRAM_FAILURE_WINDOW_MINUTES", "10")
                    ),
                },
                identity=[
                    "telegram-failures",
                    datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M"),
                ],
            )
        )
    return findings


def _action_log_failure(first_bad_id, reason):
    return Finding(
        "self_monitor",
        "action_log_chain_broken",
        "critical",
        "action log hash chain broken",
        f"Action log verification failed at row {first_bad_id if first_bad_id is not None else 'unknown'} ({reason}). Preserve the databases for review.",
        {"first_bad_id": first_bad_id, "reason": reason or "verification error"},
        identity=["action-log-chain-broken", first_bad_id, reason],
    )


def _verify_action_chain(path):
    try:
        from aegis.safety.action_log import ActionLog

        return ActionLog(path).verify_log()
    except Exception:
        return {"ok": False, "first_bad_id": None, "reason": "verification error"}
