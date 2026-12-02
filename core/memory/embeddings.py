"""Small deterministic local embeddings; no network or external service is used."""

import hashlib
import math
import re

DIMENSIONS = 384


def embed(text: str) -> list[float]:
    vector = [0.0] * DIMENSIONS
    words = re.findall(r"[\w'-]+", text.lower())
    for word in words:
        digest = hashlib.blake2b(word.encode("utf-8"), digest_size=8).digest()
        number = int.from_bytes(digest, "big")
        index = number % DIMENSIONS
        vector[index] += 1.0 if (number >> 8) & 1 else -1.0
    norm = math.sqrt(sum(value * value for value in vector)) or 1.0
    return [value / norm for value in vector]


def similarity(left: list[float], right: list[float]) -> float:
    return sum(a * b for a, b in zip(left, right))
