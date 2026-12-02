"""Deterministic simulator; never accesses cameras, microphones, or real hardware."""

from datetime import datetime, timezone
from aegis.core.home.events import SensorEvent


class Simulator:
    def __init__(self, sensor_id="sim-contact", zone="front_door"):
        self.sensor_id, self.zone = sensor_id, zone

    def emit(self, kind="contact", state="open", *, zone=None, text="") -> SensorEvent:
        return SensorEvent.parse(
            {
                "sensor_id": self.sensor_id,
                "type": kind,
                "zone": zone or self.zone,
                "state": state,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "battery": 100,
                "signal": -40,
                "text": text,
            }
        )
