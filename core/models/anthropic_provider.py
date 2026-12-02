"""Anthropic Messages API adapter."""

from aegis.core.models.base import ModelResponse, TextBlock, ToolCall, Usage


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, api_key, model, timeout=30.0):
        if not model:
            raise ValueError("An Anthropic model name must be configured.")
        from anthropic import Anthropic

        self.client = Anthropic(api_key=api_key, max_retries=0, timeout=timeout)
        self.model = model
        self._api_key = api_key

    def cancel(self):
        """Close the HTTP transport to interrupt an active request during /stop."""
        try:
            self.client.close()
        except Exception:
            pass

    def resume(self):
        from anthropic import Anthropic

        self.client = Anthropic(api_key=self._api_key, max_retries=0, timeout=30.0)

    @staticmethod
    def _system(system):
        from aegis.core.model import DEFAULT_SYSTEM_PROMPT

        text = system or DEFAULT_SYSTEM_PROMPT
        if (
            __import__("os").getenv("ANTHROPIC_PROMPT_CACHING", "true").lower()
            == "true"
        ):
            return [
                {"type": "text", "text": text, "cache_control": {"type": "ephemeral"}}
            ]
        return text

    def generate(
        self, messages, tools=None, system=None, max_tokens=2048, temperature=0.2
    ):
        tool_list = list(tools or [])
        if (
            tool_list
            and __import__("os").getenv("ANTHROPIC_PROMPT_CACHING", "true").lower()
            == "true"
        ):
            tool_list[-1] = {**tool_list[-1], "cache_control": {"type": "ephemeral"}}
        options = {
            "model": self.model,
            "max_tokens": max(1, min(int(max_tokens), 8192)),
            "system": self._system(system),
            "messages": messages,
        }
        if tool_list:
            options["tools"] = tool_list
        raw = self.client.messages.create(**options)
        blocks = []
        for item in raw.content:
            if item.type == "text":
                blocks.append(TextBlock(item.text))
            elif item.type == "tool_use":
                blocks.append(ToolCall(item.name, item.input, item.id))
        usage = raw.usage
        return ModelResponse(
            blocks,
            Usage(
                usage.input_tokens,
                usage.output_tokens,
                getattr(usage, "cache_read_input_tokens", 0),
                getattr(usage, "cache_creation_input_tokens", 0),
            ),
            raw.stop_reason,
            self.model,
            self.name,
        )

    def stream(
        self, messages, tools=None, system=None, max_tokens=2048, temperature=0.2
    ):
        options = {
            "model": self.model,
            "max_tokens": max(1, min(int(max_tokens), 8192)),
            "system": self._system(system),
            "messages": messages,
        }
        tool_list = list(tools or [])
        if tool_list:
            options["tools"] = tool_list
        with self.client.messages.stream(**options) as stream:
            yield from stream.text_stream
            final = stream.get_final_message()
            usage = final.usage
            self.last_usage = Usage(
                usage.input_tokens,
                usage.output_tokens,
                getattr(usage, "cache_read_input_tokens", 0),
                getattr(usage, "cache_creation_input_tokens", 0),
            )

    def respond(self, messages, tools, system=None, max_tokens=2048):
        return self.generate(messages, tools, system, max_tokens)

    def submit_batch(self, requests):
        """Submit prevalidated, tool-free background requests through Claude's Batch API."""
        return self.client.messages.batches.create(requests=requests)

    def retrieve_batch(self, batch_id):
        return self.client.messages.batches.retrieve(batch_id)

    def batch_results(self, batch_id):
        return self.client.messages.batches.results(batch_id)

    def cancel_batch(self, batch_id):
        return self.client.messages.batches.cancel(batch_id)
