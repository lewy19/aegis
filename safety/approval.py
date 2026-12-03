"""One-shot approval queue. Side effects run only after an explicit approval."""

import uuid
import time
import hashlib
import json
import os
import threading
from aegis.core.agent import Agent

DEFAULT_EXPIRY_SECONDS = 300


def _expiry_seconds():
    try:
        value = int(os.getenv("APPROVAL_EXPIRY_SECONDS", str(DEFAULT_EXPIRY_SECONDS)))
    except (TypeError, ValueError):
        value = DEFAULT_EXPIRY_SECONDS
    return max(60, value)


class ApprovalGate:
    def __init__(self, action_log):
        self.action_log = action_log
        self.pending = {}
        self.pending_created = {}
        self.pending_display = {}
        self.recently_expired = {}
        self._digests = {}
        self._lock = threading.RLock()
        self.notify = None
        self.loop = None

    def request(self, name, arguments, function, display=None):
        arguments = Agent._safe_values(arguments)
        display = Agent._safe_values(display) if display is not None else None
        approval_id = uuid.uuid4().hex
        shown = display if display is not None else arguments
        digest = self._digest(name, arguments, shown)
        with self._lock:
            self.pending[approval_id] = (name, arguments, function)
            self.pending_created[approval_id] = time.time()
            self.pending_display[approval_id] = shown
            self._digests[approval_id] = digest
        self.action_log.record(name, arguments, "awaiting approval")
        if self.notify and self.loop:
            import asyncio

            asyncio.run_coroutine_threadsafe(
                self.notify(approval_id, name, display or arguments), self.loop
            ).result(timeout=15)
        return f"Action {approval_id} is awaiting the user's approval in Telegram. Do not retry it."

    def decide(self, approval_id, approved):
        with self._lock:
            item = self.pending.pop(approval_id, None)
            created = self.pending_created.pop(approval_id, None)
            display = self.pending_display.pop(approval_id, None)
            expected_digest = self._digests.pop(approval_id, None)
        if not item:
            return "This approval request has expired or was already handled."
        name, arguments, function = item
        if expected_digest != self._digest(name, arguments, display):
            self.action_log.record(
                name, {}, "approval invalidated: action details changed"
            )
            return "Approval invalidated because the action details changed. No action was taken."
        expiry = _expiry_seconds()
        if created is None or time.time() - created > expiry:
            self.recently_expired[approval_id] = {
                "name": name,
                "display": display or arguments,
                "expires_at": created + expiry if created else 0,
                "expired_at": time.time(),
            }
            self.action_log.record(name, arguments, "approval expired")
            return "This approval request has expired. No action was taken."
        if not approved:
            self.action_log.record(name, arguments, "rejected by user")
            return "Rejected. No action was taken."
        try:
            result = function(**arguments)
        except Exception as exc:
            result = f"Action failed: {type(exc).__name__}: {exc}"
        self.action_log.record(name, arguments, f"approved; {result}")
        return str(result)

    def expire_pending(self):
        """Drop expired approvals so they cannot be acted on by any client."""
        maximum = _expiry_seconds()
        now = time.time()
        expired = []
        with self._lock:
            for approval_id, created in list(self.pending_created.items()):
                if now - created > maximum:
                    item = self.pending.pop(approval_id, None)
                    self.pending_created.pop(approval_id, None)
                    shown = self.pending_display.pop(approval_id, None)
                    self._digests.pop(approval_id, None)
                    if item:
                        self.recently_expired[approval_id] = {
                            "name": item[0],
                            "display": shown if shown is not None else item[1],
                            "expires_at": created + maximum,
                            "expired_at": now,
                        }
                        expired.append((item[0], item[1]))
            for approval_id, item in list(self.recently_expired.items()):
                if now - item["expired_at"] > 300:
                    self.recently_expired.pop(approval_id, None)
        for name, arguments in expired:
            self.action_log.record(name, arguments, "approval expired")

    @staticmethod
    def _digest(name, arguments, display):
        # This guards against in-memory mutation of pending actions; it is not an authentication mechanism.
        payload = json.dumps(
            [name, arguments, display],
            sort_keys=True,
            ensure_ascii=True,
            default=str,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()
