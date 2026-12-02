"""Non-executing file metadata and antivirus scans for quarantine files only."""

import os
import shutil
import subprocess
import uuid
from pathlib import Path

from aegis.tools import vt_client
from aegis.safety.action_log import ActionLog


def quarantine_dir():
    return Path(os.getenv("AEGIS_QUARANTINE", "data/quarantine")).resolve()


def validate_scan_path(path):
    raw = Path(os.path.abspath(path))
    configured_root = Path(os.path.abspath(quarantine_dir()))
    if any(
        part.is_symlink()
        for part in (raw, *raw.parents)
        if part == configured_root or part.is_relative_to(configured_root)
    ):
        raise ValueError("Symlinks are not accepted in quarantine.")
    candidate = raw.resolve(strict=True)
    root = configured_root.resolve()
    if not candidate.is_relative_to(root) or not candidate.is_file():
        raise ValueError("Files must be in the Aegis quarantine folder.")
    if os.name != "nt" and candidate.stat().st_mode & 0o111:
        raise ValueError("Executable files are not accepted in quarantine.")
    return candidate


def quarantine_bytes(data):
    root = quarantine_dir()
    root.mkdir(parents=True, exist_ok=True)
    _restrict_permissions(root, directory=True)
    target = root / f"{uuid.uuid4().hex}.bin"
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(data)
    _restrict_permissions(target)
    return target


def create_quarantine_path():
    root = quarantine_dir()
    root.mkdir(parents=True, exist_ok=True)
    _restrict_permissions(root, directory=True)
    target = root / f"{uuid.uuid4().hex}.bin"
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    _restrict_permissions(target)
    return target


def _restrict_permissions(path, directory=False):
    os.chmod(path, 0o700 if directory else 0o600)
    if os.name == "nt":
        domain = os.getenv("USERDOMAIN", "")
        username = os.environ.get("USERNAME", "")
        user = f"{domain}\\{username}" if domain else username
        rights = "(OI)(CI)M" if directory else "(R,W)"
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:{rights}"],
            capture_output=True,
            check=True,
            timeout=10,
        )


def cleanup_quarantine():
    import time

    root = quarantine_dir()
    if not root.is_dir():
        return 0
    retention = max(1, int(os.getenv("QUARANTINE_RETENTION_HOURS", "24"))) * 3600
    cutoff = time.time() - retention
    removed = 0
    for path in root.iterdir():
        try:
            if path.is_file() and path.stat().st_mtime < cutoff:
                path.unlink(missing_ok=True)
                removed += 1
        except OSError:
            continue
    return removed


def verdict_text(verdict, details=""):
    labels = {
        "clean": "CLEAN — no detections found",
        "suspicious": "SUSPICIOUS — review before use",
        "malicious": "MALICIOUS — do not use",
        "unknown": "UNKNOWN — not enough scanner data",
    }
    return f"{labels.get(verdict, labels['unknown'])}. Scans can miss new threats. {details}".strip()


def scan_file(path):
    try:
        target = validate_scan_path(path)
    except Exception:
        import hashlib

        ActionLog(os.getenv("AEGIS_DB", "aegis.db")).record_scan(
            "scan_file", hashlib.sha256(str(path).encode()).hexdigest(), "unknown"
        )
        raise
    size = target.stat().st_size
    max_size = int(os.getenv("MAX_SCAN_SIZE_MB", "20")) * 1024 * 1024
    if size > max_size:
        ActionLog(os.getenv("AEGIS_DB", "aegis.db")).record_scan(
            "scan_file", "size-limit-exceeded", "unknown"
        )
        raise ValueError("File exceeds MAX_SCAN_SIZE_MB.")
    sha256 = hashlib.sha256()
    with target.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            sha256.update(chunk)
    digest = sha256.hexdigest()
    with target.open("rb") as source:
        sample = source.read(8192)
    try:
        import magic

        file_type = magic.from_buffer(sample, mime=True)
    except Exception:
        file_type = "unknown"
    clam = {"available": False, "matches": []}
    try:
        run = subprocess.run(
            [os.getenv("CLAMSCAN_BIN", "clamscan"), "--no-summary", str(target)],
            capture_output=True,
            text=True,
            timeout=180,
            env={"PATH": os.environ.get("PATH", "")},
            check=False,
        )
        clam = {
            "available": run.returncode in (0, 1),
            "infected": run.returncode == 1,
            "matches": [
                line.rsplit(":", 1)[-1].replace(" FOUND", "").strip()
                for line in run.stdout.splitlines()
                if line.endswith(" FOUND")
            ],
        }
    except (OSError, subprocess.TimeoutExpired):
        pass
    yara_matches = []
    yara_available = False
    rules = Path(os.getenv("YARA_RULES_DIR", "rules"))
    try:
        import yara

        rule_files = list(rules.glob("*.yar")) + list(rules.glob("*.yara"))
        if rule_files:
            compiled = yara.compile(
                filepaths={str(i): str(rule) for i, rule in enumerate(rule_files)}
            )
            yara_matches = [
                str(match) for match in compiled.match(str(target), timeout=15)
            ]
            yara_available = True
    except Exception:
        pass
    vt = vt_client.report_summary(vt_client.file_report(digest))
    if clam.get("infected") or yara_matches or vt["malicious"]:
        verdict = "malicious"
    elif vt["suspicious"]:
        verdict = "suspicious"
    elif clam["available"] or yara_available or vt["available"]:
        verdict = "clean"
    else:
        verdict = "unknown"
    archive_note = (
        "archive, not extracted"
        if file_type
        in {
            "application/zip",
            "application/x-tar",
            "application/gzip",
            "application/x-7z-compressed",
            "application/x-rar",
            "application/vnd.rar",
            "application/x-bzip2",
            "application/x-xz",
        }
        else None
    )
    result = {
        "verdict": verdict,
        "summary": verdict_text(verdict),
        "sha256": digest,
        "file_type": file_type,
        "size_bytes": size,
        "clamav": clam,
        "yara_matches": yara_matches,
        "yara_available": yara_available,
        "virustotal": vt,
        "archive_note": archive_note,
    }
    ActionLog(os.getenv("AEGIS_DB", "aegis.db")).record_scan(
        "scan_file", digest, verdict
    )
    return result


def update_signatures():
    result = subprocess.run(
        [os.getenv("FRESHCLAM_BIN", "freshclam")],
        capture_output=True,
        text=True,
        timeout=600,
        env={"PATH": os.environ.get("PATH", "")},
        check=False,
    )
    rules_dir = Path(os.getenv("YARA_RULES_DIR", "rules")).resolve()
    trusted = os.getenv("YARA_TRUSTED_FOLDER")
    updated = []
    if trusted:
        trusted_dir = Path(trusted).resolve(strict=True)
        if not trusted_dir.is_dir():
            raise ValueError("YARA_TRUSTED_FOLDER must be a folder.")
        rules_dir.mkdir(parents=True, exist_ok=True)
        for rule in (*trusted_dir.glob("*.yar"), *trusted_dir.glob("*.yara")):
            if rule.is_file():
                destination = rules_dir / rule.name
                shutil.copyfile(rule, destination)
                updated.append(destination.name)
    return {
        "freshclam_exit_code": result.returncode,
        "freshclam_summary": (result.stdout + "\n" + result.stderr)[-2000:],
        "yara_rules_updated": updated,
        "note": "YARA rules are copied only from YARA_TRUSTED_FOLDER, a folder you manage.",
    }
