"""Hash-only VirusTotal lookups and ClamAV scans of new Downloads files."""

import hashlib
import os
import subprocess
import time
from pathlib import Path

from aegis.monitor.findings import Finding, now_utc
from aegis.monitors.common import configured_paths
from aegis.tools import vt_client


def downloads_path():
    configured = configured_paths("DOWNLOADS_PATH")
    if configured:
        return configured[0]
    return (Path.home() / "Downloads").resolve()


def _hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def scan_download(path, store, stable_wait=1):
    path = Path(path).expanduser()
    if path.is_symlink():
        raise ValueError("Symbolic links are not scanned by the Downloads monitor.")
    path = path.resolve(strict=True)
    root = downloads_path()
    if (
        path == root
        or root not in path.parents
        or not path.is_file()
        or path.is_symlink()
    ):
        raise ValueError(
            "Download must be a regular file inside the configured Downloads folder."
        )
    if not os.getenv("WORK_MODE_ENABLED", "false").lower() == "true":
        work_roots = configured_paths("WORK_WATCH_PATHS")
        if any(path == work or work in path.parents for work in work_roots):
            raise ValueError("Work paths are excluded while WORK_MODE_ENABLED=false.")
    first = path.stat()
    if stable_wait:
        time.sleep(min(stable_wait, 3))
    second = path.stat()
    if first.st_size != second.st_size or first.st_mtime_ns != second.st_mtime_ns:
        return []
    max_mb = max(1, int(os.getenv("MAX_SCAN_SIZE_MB", "20")))
    if second.st_size > max_mb * 1024 * 1024:
        return [
            Finding(
                "downloads",
                "size_limit",
                "medium",
                "New download exceeds scan size limit",
                "A new file is too large for the configured automated scan. It was not uploaded or executed.",
                {"path": str(path), "size_bytes": second.st_size, "limit_mb": max_mb},
                identity=[str(path), "size", second.st_size],
            )
        ]
    digest = _hash(path)
    with store._connect() as db:
        if db.execute(
            "SELECT 1 FROM download_seen WHERE sha256=?", (digest,)
        ).fetchone():
            return []
        with db:
            db.execute(
                "INSERT OR IGNORE INTO download_seen(sha256,first_seen) VALUES(?,?)",
                (digest, now_utc()),
            )
    clam = {"available": False, "infected": False, "matches": []}
    try:
        result = subprocess.run(
            [os.getenv("CLAMSCAN_BIN", "clamscan"), "--no-summary", str(path)],
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
            env={"PATH": os.environ.get("PATH", "")},
        )
        clam = {
            "available": result.returncode in (0, 1),
            "infected": result.returncode == 1,
            "matches": [
                line.rsplit(":", 1)[-1].replace(" FOUND", "").strip()[:100]
                for line in result.stdout.splitlines()
                if line.endswith(" FOUND")
            ][:10],
        }
    except (OSError, subprocess.TimeoutExpired):
        return [
            Finding(
                "downloads",
                "clamav_unavailable",
                "high",
                "Download scan incomplete",
                "ClamAV could not complete the automatic download scan.",
                {"path": str(path), "sha256": digest, "clamav_available": False},
                identity=[digest, "clamav-error"],
            )
        ]
    vt = vt_client.report_summary(vt_client.file_report(digest))
    if clam["infected"] or vt["malicious"]:
        severity, title = "critical", "Potentially malicious download detected"
    elif vt["suspicious"]:
        severity, title = "high", "Suspicious download reputation"
    elif not clam["available"] and not vt["available"]:
        severity, title = "medium", "Download scan had no available results"
    else:
        # No routine clean notification; the hash remains recorded for deduplication.
        return []
    return [
        Finding(
            "downloads",
            "scan_result",
            severity,
            title,
            "Automatic checks found a detection. The file was not opened, uploaded, or sandboxed.",
            {
                "path": str(path),
                "sha256": digest,
                "clamav": clam,
                "virustotal": {
                    key: vt[key]
                    for key in ("available", "malicious", "suspicious", "vendors")
                },
            },
            identity=[digest, title],
        )
    ]
