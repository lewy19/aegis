"""HMAC-authenticated, timestamped, one-time device command validation."""

import hashlib
import hmac
import json
import time


class CommandAuthenticator:
    def __init__(self, secret: bytes, *, max_skew_seconds=30, nonce_limit=4096):
        if len(secret) < 32:
            raise ValueError("device command secret must be at least 32 bytes")
        self.secret, self.max_skew, self.nonce_limit = (
            secret,
            max_skew_seconds,
            nonce_limit,
        )
        self.used = set()

    def sign(self, command: dict) -> str:
        raw = json.dumps(command, sort_keys=True, separators=(",", ":")).encode()
        return hmac.new(self.secret, raw, hashlib.sha256).hexdigest()

    def verify(self, command: dict, signature: str, *, now=None) -> bool:
        if not isinstance(command, dict) or set(command) != {
            "action",
            "timestamp",
            "nonce",
            "mode",
        }:
            return False
        action, nonce = command["action"], command["nonce"]
        if (
            action not in {"arm", "disarm", "siren_on", "siren_off"}
            or not isinstance(nonce, str)
            or not 16 <= len(nonce) <= 128
        ):
            return False
        stamp = command["timestamp"]
        if (
            not isinstance(stamp, int)
            or isinstance(stamp, bool)
            or abs((now if now is not None else int(time.time())) - stamp)
            > self.max_skew
        ):
            return False
        if nonce in self.used:
            return False
        expected = self.sign(command)
        if not isinstance(signature, str) or not hmac.compare_digest(
            signature, expected
        ):
            return False
        if len(self.used) >= self.nonce_limit:
            return False
        self.used.add(nonce)
        return True
