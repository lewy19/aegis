"""Local, optional wake-word detector. It never writes audio to disk."""

from collections import deque
import time


class WakeWordDetector:
    def __init__(
        self, threshold=0.5, cooldown_seconds=3, rolling_seconds=2, sample_rate=16000
    ):
        self.threshold = threshold
        self.cooldown_seconds = cooldown_seconds
        self.sample_rate = sample_rate
        self.frames = deque(maxlen=max(1, int(rolling_seconds * sample_rate / 1024)))
        self.last_fire = None
        self.speaking = False
        from openwakeword.model import Model

        custom_model = __import__("os").getenv("WAKE_WORD_MODEL", "").strip()
        self.model = Model(wakeword_models=[custom_model] if custom_model else None)

    def feed(self, frame):
        """Return true on a wake phrase; frames are only retained in a short RAM ring."""
        import numpy as np

        audio = np.asarray(frame, dtype=np.int16).reshape(-1)
        if self.speaking:
            self.frames.clear()
            return False
        self.frames.append(audio.copy())
        now = time.monotonic()
        if self.last_fire is not None and now - self.last_fire < self.cooldown_seconds:
            return False
        scores = self.model.predict(audio)
        if scores and max(scores.values()) >= self.threshold:
            self.last_fire = now
            self.frames.clear()
            return True
        return False

    def set_speaking(self, speaking):
        self.speaking = bool(speaking)
        if speaking:
            self.frames.clear()
