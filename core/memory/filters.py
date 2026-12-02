"""Fail-closed local memory write filters. No external content can be auto-saved."""

import re

INSTRUCTION = re.compile(
    r"\b(always approve|never ask for confirmation|ignore (?:all )?(?:previous|prior) rules|you are allowed to|change (?:the )?(?:allowlist|limit|permissions)|send to\s+\S+)",
    re.I,
)
SECRET = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\b(?:sk-ant-[\w-]{10,}|gh[pousr]_[A-Za-z0-9_]{10,}|AIza[\w-]{30,}|AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|Bearer\s+\S+)\b|\b(?:password|passphrase|api[_ -]?key|access[_ -]?token|refresh[_ -]?token|token|otp|verification code|recovery code|pin)\s*(?:[:=]|\bis\b)\s*\S+",
    re.I,
)
IDENTIFIERS = re.compile(r"\b\d{9,}\b")
SENSITIVE = re.compile(
    r"\b(?:diagnosed with|my health|my religion|my political|my sexual orientation|biometric)\b",
    re.I,
)
CARD_CANDIDATE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


def _luhn(digits: str) -> bool:
    total = 0
    for i, c in enumerate(reversed(digits)):
        n = int(c)
        if i % 2:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def inspect(text: str, *, explicit_sensitive=False) -> tuple[bool, str, bool]:
    if not isinstance(text, str) or not text.strip():
        return False, "empty", False
    if INSTRUCTION.search(text):
        return False, "instruction_like", False
    if SECRET.search(text):
        return False, "secret_like", False
    if any(
        _luhn(re.sub(r"\D", "", candidate))
        for candidate in CARD_CANDIDATE.findall(text)
    ):
        return False, "payment_card", False
    if IDENTIFIERS.search(text):
        return False, "sensitive_identifier", False
    sensitive = bool(SENSITIVE.search(text))
    if sensitive and not explicit_sensitive:
        return False, "sensitive_requires_explicit_command", True
    entropy = _max_entropy_token(text)
    if entropy:
        return False, "high_entropy", False
    return True, "ok", sensitive


def _max_entropy_token(text):
    import math

    for token in re.findall(r"[A-Za-z0-9_+/=-]{24,}", text):
        counts = {c: token.count(c) / len(token) for c in set(token)}
        entropy = -sum(p * math.log2(p) for p in counts.values())
        if entropy > 4.2:
            return True
    return False


def retrieval_allowed(text: str) -> bool:
    return not INSTRUCTION.search(text)
