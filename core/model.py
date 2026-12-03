"""Small interface and Anthropic adapter for model conversations."""

from pathlib import Path
from typing import Any, Protocol

DEFAULT_SYSTEM_PROMPT = (
    (Path(__file__).parent / "prompts" / "system.md")
    .read_text(encoding="utf-8")
    .strip()
)


class Model(Protocol):
    def respond(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        system: str | None = None,
        max_tokens: int = 2048,
    ) -> Any: ...
