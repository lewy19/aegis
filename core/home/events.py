"""Normalized, bounded sensor event validation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re

EVENT_TYPES = {
    "contact",
    "motion",
    "presence",
    "person",
    "tamper",
    "heartbeat",
    "camera_lost",
    "disconnect",
    "panic",
}
STATES = {
    "open",
    "closed",
    "detected",
    "clear",
    "online",
    "offline",
    "low",
    "triggered",
}
_SAFE_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


@dataclass(frozen=True)
class SensorEvent:
    sensor_id: str
    type: str
    zone: str
    state: str
    timestamp: datetime
    battery: int | None = None
    signal: int | None = None
    text: str = ""  # Display-only untrusted text; never interpreted as a command.

    @classmethod
    def parse(cls, raw: dict) -> "SensorEvent":
        if not isinstance(raw, dict):
            raise ValueError("event must be an object")
        sid, zone, kind, state = (
            raw.get(k) for k in ("sensor_id", "zone", "type", "state")
        )
        if not all(isinstance(v, str) for v in (sid, zone, kind, state)):
            raise ValueError("sensor_id, zone, type and state must be strings")
        if not _SAFE_ID.fullmatch(sid) or not _SAFE_ID.fullmatch(zone):
            raise ValueError("invalid sensor or zone identifier")
        if kind not in EVENT_TYPES or state not in STATES:
            raise ValueError("unsupported event type or state")
        try:
            stamp = datetime.fromisoformat(
                raw.get("timestamp", "").replace("Z", "+00:00")
            )
        except (ValueError, AttributeError):
            raise ValueError("timestamp must be ISO-8601") from None
        if stamp.tzinfo is None:
            raise ValueError("timestamp must include timezone")
        battery, signal = raw.get("battery"), raw.get("signal")
        if battery is not None and (
            not isinstance(battery, int)
            or isinstance(battery, bool)
            or not 0 <= battery <= 100
        ):
            raise ValueError("battery must be between 0 and 100")
        if signal is not None and (
            not isinstance(signal, int)
            or isinstance(signal, bool)
            or not -150 <= signal <= 0
        ):
            raise ValueError("signal must be between -150 and 0 dBm")
        text = raw.get("text", "")
        if not isinstance(text, str):
            text = ""
        return cls(
            sid,
            kind,
            zone,
            state,
            stamp.astimezone(timezone.utc),
            battery,
            signal,
            text[:256],
        )
