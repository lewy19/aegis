"""One-shot approval queue. Side effects run only after an explicit approval."""
import uuid
from aegis.core.agent import Agent


class ApprovalGate:
    def __init__(self, action_log):
        self.action_log = action_log
        self.pending = {}
        self.notify = None
        self.loop = None

    def request(self, name, arguments, function, display=None):
        arguments = Agent._safe_values(arguments)
        display = Agent._safe_values(display) if display is not None else None
        approval_id = uuid.uuid4().hex
        self.pending[approval_id] = (name, arguments, function)
        self.action_log.record(name, arguments, "awaiting approval")
        if self.notify and self.loop:
            import asyncio
            asyncio.run_coroutine_threadsafe(self.notify(approval_id, name, display or arguments), self.loop).result(timeout=15)
        return f"Action {approval_id} is awaiting the user's approval in Telegram. Do not retry it."

    def decide(self, approval_id, approved):
        item = self.pending.pop(approval_id, None)
        if not item:
            return "This approval request has expired or was already handled."
        name, arguments, function = item
        if not approved:
            self.action_log.record(name, arguments, "rejected by user")
            return "Rejected. No action was taken."
        try:
            result = function(**arguments)
        except Exception as exc:
            result = f"Action failed: {type(exc).__name__}: {exc}"
        self.action_log.record(name, arguments, f"approved; {result}")
        return str(result)
