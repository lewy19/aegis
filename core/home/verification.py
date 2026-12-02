"""Correlation rules; single uncorrelated triggers never activate the siren."""

from datetime import timedelta


class EventVerifier:
    def __init__(self, window_seconds: int = 30):
        if not 1 <= window_seconds <= 300:
            raise ValueError("correlation window must be 1..300 seconds")
        self.window = timedelta(seconds=window_seconds)
        self.recent = []

    def add(self, event) -> bool:
        self.recent = [
            e for e in self.recent if event.timestamp - e.timestamp <= self.window
        ]
        triggering = event.state in {
            "open",
            "detected",
            "triggered",
        } and event.type in {"contact", "motion", "presence", "person", "panic"}
        if not triggering:
            return False
        if event.type == "panic":
            self.recent.append(event)
            return True
        correlated = any(
            e.zone != event.zone or ({e.type, event.type} >= {"contact", "presence"})
            for e in self.recent
        )
        self.recent.append(event)
        return correlated
