"""Arming state machine. Local controller remains authoritative when Aegis is offline."""

from enum import Enum
import hashlib
import hmac
import secrets
import time


class Mode(str, Enum):
    DISARMED = "DISARMED"
    HOME = "HOME"
    AWAY = "AWAY"
    NIGHT = "NIGHT"


class AlarmState(str, Enum):
    IDLE = "idle"
    PRE_ALERT = "pre-alert"
    ALERT = "alert"
    ALARM = "alarm"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"


class HomeController:
    """Small controller model, suitable for a local relay or the simulator."""

    def __init__(
        self, pin_hash: str | None = None, entry_delay: int = 20, exit_delay: int = 30
    ):
        self.mode = Mode.DISARMED
        self.state = AlarmState.IDLE
        self.siren_on = False
        self.lights_on = False
        self.aegis_online = True
        self.pin_hash = pin_hash
        self.entry_delay, self.exit_delay = entry_delay, exit_delay
        self.deadline = None
        self.events = []
        self._pin_failures = 0
        self._pin_block_until = 0.0

    @staticmethod
    def hash_pin(pin: str, salt: bytes | None = None) -> str:
        if not isinstance(pin, str) or len(pin) < 8 or len(pin) > 128:
            raise ValueError("PIN must be at least 8 characters")
        salt = salt or secrets.token_bytes(16)
        digest = hashlib.scrypt(pin.encode(), salt=salt, n=2**14, r=8, p=1).hex()
        return f"{salt.hex()}:{digest}"

    def _valid_pin(self, pin: str | None) -> bool:
        if (
            not pin
            or len(pin) < 8
            or not self.pin_hash
            or time.monotonic() < self._pin_block_until
        ):
            return False
        salt_hex, expected = self.pin_hash.split(":", 1)
        actual = hashlib.scrypt(
            pin.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1
        ).hex()
        valid = hmac.compare_digest(actual, expected)
        self._pin_failures = 0 if valid else self._pin_failures + 1
        if self._pin_failures >= 5:
            self._pin_block_until = time.monotonic() + 300
            self._pin_failures = 0
        return valid

    def arm(self, mode: Mode | str, *, authenticated: bool = False):
        if not authenticated:
            raise PermissionError("arming requires an authenticated control path")
        self.mode = Mode(mode)
        self.state = AlarmState.IDLE
        self.deadline = time.monotonic() + self.exit_delay
        self.events.append({"action": "arm", "mode": self.mode.value})

    def disarm(
        self, *, pin: str | None = None, reauthenticated: bool = False, source: str = ""
    ):
        if source.lower() in {"voice", "face", "wifi", "presence"}:
            raise PermissionError(
                "this signal may suggest disarming but cannot authorize it"
            )
        if not (reauthenticated or self._valid_pin(pin)):
            raise PermissionError("valid PIN or fresh re-authentication required")
        self.mode, self.state = Mode.DISARMED, AlarmState.RESOLVED
        self.siren_on = self.lights_on = False
        self.deadline = None
        self.events.append({"action": "disarm"})

    def trigger(self, correlated: bool, *, panic: bool = False):
        if self.mode == Mode.DISARMED and not panic:
            return "disarmed"
        if self.deadline and time.monotonic() < self.deadline:
            return "exit-delay"
        self.state = AlarmState.ALARM if correlated or panic else AlarmState.ALERT
        if self.state == AlarmState.ALARM:
            self.siren_on = self.lights_on = True
        self.events.append(
            {"action": "panic" if panic else "trigger", "state": self.state.value}
        )
        return self.state.value

    def acknowledge(self):
        self.state = AlarmState.ACKNOWLEDGED
        self.events.append({"action": "acknowledge"})

    def resolve(self):
        if self.mode != Mode.DISARMED:
            raise PermissionError(
                "disarm through the authenticated path before resolving"
            )
        self.state = AlarmState.RESOLVED

    def stop_ai(self):
        """Kill switch intentionally leaves local alarm and arming state intact."""
        self.events.append({"action": "ai-stop"})
