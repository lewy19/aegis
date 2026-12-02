"""Evidence hashing and incident archive helpers; upload requires configured encrypted storage."""

from __future__ import annotations
import hashlib
import json
from pathlib import Path
import zipfile


def hash_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def record_evidence(
    path: str | Path, action_log, incident_id: str, *, uploader=None
) -> dict:
    file_path = Path(path)
    result = {"file": file_path.name, "sha256": hash_file(file_path)}
    action_log.record(
        "home_evidence",
        {"incident_id": incident_id, "sha256": result["sha256"]},
        {"status": "hashed"},
    )
    if uploader is None:
        result["upload"] = "not_configured"
        action_log.record(
            "home_evidence_upload",
            {"incident_id": incident_id, "sha256": result["sha256"]},
            {"status": "missing_uploader"},
        )
        result["alert"] = "Off-site evidence upload is not configured."
    else:
        try:
            uploader(file_path)
            result["upload"] = "uploaded"
            action_log.record(
                "home_evidence_upload",
                {"incident_id": incident_id, "sha256": result["sha256"]},
                {"status": "uploaded"},
            )
        except Exception:
            result["upload"] = "failed"
            result["alert"] = "Evidence upload failed; check storage connectivity."
            action_log.record(
                "home_evidence_upload",
                {"incident_id": incident_id, "sha256": result["sha256"]},
                {"status": "failed"},
            )
    return result


def build_incident_report(incident: dict, output: str | Path) -> Path:
    """Build an evidence bundle containing only explicitly referenced evidence files."""
    out = Path(output)
    out.parent.mkdir(parents=True, exist_ok=True)
    files = incident.get("files", [])
    lines = [
        "Aegis incident report",
        f"Incident: {incident.get('id', 'unknown')}",
        f"Clock sync: {incident.get('clock_sync', 'unknown')}",
        "",
        "Timeline:",
    ]
    lines += [
        f"{e.get('timestamp', 'unknown')} - {str(e.get('description', 'event'))[:240]}"
        for e in incident.get("timeline", [])
    ]
    lines += ["", "Evidence SHA-256:"]
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for entry in files:
            source = Path(entry["path"]).resolve()
            archive.write(source, arcname=f"evidence/{source.name}")
            lines.append(f"{hash_file(source)}  evidence/{source.name}")
        archive.writestr("README.txt", "\n".join(lines) + "\n")
        archive.writestr(
            "timeline.json",
            json.dumps(incident.get("timeline", []), ensure_ascii=False, indent=2),
        )
    return out
