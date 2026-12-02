"""Remove common credential formats before content reaches prompts or audit logs."""

import re
import os

_SECRET_PATTERNS = [
    re.compile(r"(?i)\bsk-ant-[A-Za-z0-9_-]{10,}"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{10,}"),
    re.compile(r"\bya29\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b1//[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(
        r"(?i)\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passcode|token|secret|otp|cvv)\s*[:=]\s*[\"']?[^\s,;\"']+"
    ),
    re.compile(
        r"(?i)\b(?:password|passcode|one.?time(?:.?code)?|verification code|2fa(?: code)?|otp|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|secret|token|cvv|card number)\s+(?:is|equals)\s*[\"']?[^\s,;\"']+"
    ),
    re.compile(r"(?i)(?:credit card|card number|cc number)\D{0,12}(?:\d[ -]?){13,19}"),
    re.compile(
        r"(?i)[?&](?:token|access_token|refresh_token|secret|password|api[_-]?key|client[_-]?secret|signature|sig|credential|authorization|auth|code)=[^&#\s]+"
    ),
    re.compile(r"\b[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{8,}\b"),
]


def redact_secrets(value: str) -> str:
    value = str(value)
    for pattern in _SECRET_PATTERNS:
        value = pattern.sub("[REDACTED CREDENTIAL]", value)
    configured = {
        item
        for key, item in os.environ.items()
        if any(
            part in key.upper()
            for part in ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")
        )
        and len(item) >= 6
        and item.lower() not in {"replace_me", "changeme"}
    }
    for secret in sorted(configured, key=len, reverse=True):
        value = value.replace(secret, "[REDACTED CREDENTIAL]")
    return value
