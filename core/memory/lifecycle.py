"""Memory expiry and superseding helpers."""

import os


def expiry_for(kind, now):
    if kind != "episodic":
        return None
    import datetime

    days = max(1, int(os.getenv("EPISODIC_RETENTION_DAYS", "90")))
    return (
        datetime.datetime.fromtimestamp(now, datetime.timezone.utc)
        + datetime.timedelta(days=days)
    ).isoformat()
