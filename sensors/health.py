"""Conservative outage and sensor health findings."""

from datetime import datetime, timedelta, timezone


class HealthMonitor:
    def __init__(self, timeout_seconds=90):
        self.timeout = timedelta(seconds=timeout_seconds)
        self.last_seen = {}
        self.disconnects = {}

    def heartbeat(self, source: str, when=None):
        self.last_seen[source] = when or datetime.now(timezone.utc)

    def disconnected(self, source: str, when=None):
        stamp = when or datetime.now(timezone.utc)
        previous_count, previous_stamp = self.disconnects.get(source, (0, None))
        if previous_stamp is None or stamp - previous_stamp > self.timeout:
            previous_count = 0
        self.disconnects[source] = (
            previous_count + 1,
            stamp,
        )

    def findings(self, now=None, armed=False):
        now = now or datetime.now(timezone.utc)
        findings = []
        for source, stamp in self.last_seen.items():
            if now - stamp > self.timeout:
                findings.append(
                    {
                        "severity": "HIGH" if armed else "MEDIUM",
                        "kind": "heartbeat_lost",
                        "source": source,
                    }
                )
        for source, (count, stamp) in self.disconnects.items():
            if now - stamp <= self.timeout and count >= 3:
                findings.append(
                    {
                        "severity": "HIGH",
                        "kind": "repeated_disconnects",
                        "source": source,
                    }
                )
        return findings
