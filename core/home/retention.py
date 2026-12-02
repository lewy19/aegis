"""Delete expired clips unless the owning incident is explicitly marked to keep."""

from datetime import datetime, timedelta, timezone
from pathlib import Path


def cleanup_footage(directory, retention_days=14, keep_incidents=()):
    if not 1 <= int(retention_days) <= 3650:
        raise ValueError("retention days must be 1..3650")
    root = Path(directory).resolve()
    if not root.exists():
        return []
    cutoff = datetime.now(timezone.utc) - timedelta(days=int(retention_days))
    deleted = []
    keep = set(keep_incidents)
    for file in root.rglob("*"):
        if not file.is_file() or any(
            part in keep for part in file.relative_to(root).parts
        ):
            continue
        stamp = datetime.fromtimestamp(file.stat().st_mtime, timezone.utc)
        if stamp < cutoff:
            file.unlink()
            deleted.append(str(file))
    return deleted
