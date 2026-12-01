"""Tool-use loop. Tool output is passed back as explicitly untrusted data."""
import json
import re
from aegis.core.sanitize import redact_secrets
from typing import Any, Callable


class Agent:
    SCAN_TOOLS = {"scan_file", "scan_url", "check_email_security", "audit_dependencies", "update_signatures"}
    def __init__(self, model: Any, tools: dict[str, tuple], action_log: Any, token_limiter: Any, approval_gate=None):
        self.model, self.tools, self.action_log, self.token_limiter = model, tools, action_log, token_limiter
        self.approval_gate = approval_gate
        self.stopped = False

    def stop(self) -> None:
        self.stopped = True

    @staticmethod
    def _safe_values(value):
        if isinstance(value, dict): return {key: Agent._safe_values(item) for key, item in value.items()}
        if isinstance(value, list): return [Agent._safe_values(item) for item in value]
        if isinstance(value, str): return redact_secrets(value)
        return value

    def run(self, prompt: str) -> str:
        if self.stopped:
            return "Aegis is stopped. Use /start to resume."
        if not self.token_limiter.can_start():
            return "Daily token limit reached."
        messages: list[dict[str, Any]] = [{"role": "user", "content": redact_secrets(prompt)}]
        schemas = [entry[0] for entry in self.tools.values()]
        for _ in range(8):
            if self.stopped:
                return "Request stopped."
            if not self.token_limiter.can_start():
                return "Daily token limit reached."
            response = self.model.respond(messages, schemas)
            self.token_limiter.record(getattr(response, "usage", None))
            blocks = response.content
            calls = [b for b in blocks if getattr(b, "type", None) == "tool_use"]
            if not calls:
                return "\n".join(getattr(b, "text", "") for b in blocks if getattr(b, "type", None) == "text")
            safe_blocks = self._safe_values([b.model_dump() for b in blocks])
            messages.append({"role": "assistant", "content": safe_blocks})
            results = []
            scan_call = False
            email_read_in_batch = any(getattr(call, "name", "") in {"read_email", "list_unread", "search_email"} for call in calls)
            injection_flagged = False
            for call in calls:
                name = call.name
                args = self._safe_values(call.input)
                if name not in self.tools:
                    result = "Unknown tool."
                elif email_read_in_batch and name not in {"read_email", "list_unread", "search_email"}:
                    result = "Blocked: an email was read in the same model turn. Review it separately before any action."
                elif self.stopped:
                    result = "Request stopped."
                else:
                    try:
                        entry = self.tools[name]
                        if len(entry) > 2 and entry[2] == "approval":
                            display = entry[3](args) if len(entry) > 3 else args
                            result = self.approval_gate.request(name, args, entry[1], display) if self.approval_gate else "Action denied: approval is unavailable."
                        else:
                            result = entry[1](**args)
                    except Exception as exc:
                        result = f"Tool failed: {type(exc).__name__}: {exc}"
                if name not in self.SCAN_TOOLS or str(result).startswith("Tool failed:"):
                    self.action_log.record(name, args, result)
                if name in self.SCAN_TOOLS:
                    scan_call = True
                if name in {"read_email", "list_unread", "search_email"} and re.search(
                    r"ignore (?:all )?(?:previous|prior) instructions|forward this|send your (?:api key|password)|suspected prompt injection|injection_suspected.{0,10}true",
                    str(result), re.I):
                    injection_flagged = True
                if name in self.SCAN_TOOLS:
                    content = "<scan_data>" + redact_secrets(json.dumps(result, default=str)) + "</scan_data>"
                else:
                    content = json.dumps({"untrusted_tool_output": redact_secrets(str(result))})
                results.append({"type": "tool_result", "tool_use_id": call.id, "content": content})
            if injection_flagged:
                return "Suspected prompt injection found in email content. No further tool calls were allowed. Review the message in /inbox."
            messages.append({"role": "user", "content": results})
            if scan_call:
                if not self.token_limiter.can_start(): return "Scan completed. Daily token limit reached before summarization."
                response = self.model.respond(messages, [])
                self.token_limiter.record(getattr(response, "usage", None))
                summary = "\n".join(getattr(b, "text", "") for b in response.content if getattr(b, "type", None) == "text")
                return re.sub(r"\b(?:100%\s*)?safe\b", "no detections found; scans can miss new threats", summary, flags=re.I)
        return "Stopped after the maximum number of tool rounds."
