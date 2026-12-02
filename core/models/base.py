"""Small provider interface and normalized response objects."""

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass
class ToolCall:
    name: str
    input: dict[str, Any]
    id: str
    type: str = "tool_use"

    def model_dump(self):
        return {
            "type": self.type,
            "name": self.name,
            "input": self.input,
            "id": self.id,
        }


@dataclass
class TextBlock:
    text: str
    type: str = "text"

    def model_dump(self):
        return {"type": self.type, "text": self.text}


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_input_tokens: int = 0
    cache_creation_input_tokens: int = 0


@dataclass
class ModelResponse:
    content: list[Any]
    usage: Usage
    stop_reason: str | None
    model: str
    provider: str
    tier: str = ""
    reason: str = ""


class ModelProvider(Protocol):
    name: str
    model: str

    def generate(
        self, messages, tools=None, system=None, max_tokens=2048, temperature=0.2
    ): ...
    def stream(
        self, messages, tools=None, system=None, max_tokens=2048, temperature=0.2
    ): ...


class InvalidToolCall(ValueError):
    """Provider returned a tool call that must be rejected without repair."""
