"""Validated sensor event coordinator; never sends event text to a model or shell."""

from aegis.core.home.events import SensorEvent
from aegis.core.home.verification import EventVerifier
from aegis.sensors.health import HealthMonitor


class HomeSecurityService:
    def __init__(
        self, controller, action_log, *, correlation_seconds=30, zone_modes=None
    ):
        self.controller = controller
        self.log = action_log
        self.verifier = EventVerifier(correlation_seconds)
        self.health = HealthMonitor()
        self.zone_modes = zone_modes or {
            "front_door": {"HOME", "AWAY", "NIGHT"},
            "back_door": {"HOME", "AWAY", "NIGHT"},
            "living_room": {"AWAY"},
        }

    def ingest(self, raw: dict):
        event = SensorEvent.parse(raw)
        if event.type == "heartbeat" and event.state == "online":
            self.health.heartbeat(event.sensor_id, event.timestamp)
        if event.type == "disconnect":
            self.health.disconnected(event.sensor_id, event.timestamp)
        current_mode = self.controller.mode.value
        active_zone = (
            current_mode != "DISARMED"
            and current_mode in self.zone_modes.get(event.zone, set())
        )
        correlated = self.verifier.add(event) if active_zone else False
        state = (
            self.controller.trigger(correlated, panic=event.type == "panic")
            if active_zone
            and event.type in {"contact", "motion", "presence", "person", "panic"}
            else "observed"
        )
        # Log only normalized bounded metadata; sensor text remains display-only and untrusted.
        args = {
            "sensor_id": event.sensor_id,
            "type": event.type,
            "zone": event.zone,
            "state": event.state,
            "timestamp": event.timestamp.isoformat(),
        }
        self.log.record(
            "home_sensor_event",
            args,
            {
                "alarm_state": state,
                "correlated": correlated,
                "active_zone": active_zone,
            },
        )
        return {
            "alarm_state": state,
            "correlated": correlated,
            "active_zone": active_zone,
            "siren_on": self.controller.siren_on,
        }

    def findings(self):
        return self.health.findings(armed=self.controller.mode.value != "DISARMED")
