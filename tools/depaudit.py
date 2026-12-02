"""Read-only dependency audits; no project code or install hooks are run."""

import json
import os
import shutil
import subprocess
import hashlib
import tempfile
from pathlib import Path
from aegis.safety.action_log import ActionLog


def _run(command, cwd, timeout=240):
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={
                "PATH": os.environ.get("PATH", ""),
                "SystemRoot": os.environ.get("SystemRoot", ""),
                "PIP_CONFIG_FILE": os.devnull,
                "PIP_INDEX_URL": "https://pypi.org/simple",
                "npm_config_registry": "https://registry.npmjs.org/",
            },
        )
        return result.returncode, result.stdout, result.stderr
    except (OSError, subprocess.TimeoutExpired):
        return None, "", "scanner unavailable or timed out"


def _pip_audit(repo):
    reports = []
    files = list(repo.glob("requirements*.txt"))
    if not files:
        return {
            "available": False,
            "findings": [],
            "note": "No top-level requirements files found.",
        }
    if not shutil.which("pip-audit"):
        return {
            "available": False,
            "findings": [],
            "note": "pip-audit is not installed.",
        }
    for req in files:
        from packaging.requirements import Requirement

        sanitized = []
        for line in req.read_text(encoding="utf-8", errors="replace").splitlines():
            text = line.split("#", 1)[0].strip()
            if not text or text.startswith(("-", "git+", "http:", "https:")):
                continue
            try:
                item = Requirement(text)
                if not item.url:
                    sanitized.append(str(item))
            except Exception:
                continue
        if not sanitized:
            continue
        with tempfile.TemporaryDirectory() as temp:
            safe_req = Path(temp) / "requirements.txt"
            safe_req.write_text("\n".join(sanitized), encoding="utf-8")
            code, out, err = _run(
                ["pip-audit", "--format", "json", "--requirement", str(safe_req)], temp
            )
        try:
            payload = json.loads(out or "{}")
        except json.JSONDecodeError:
            payload = {}
        if code not in (0, 1):
            continue
        for item in payload.get("dependencies", []):
            for vuln in item.get(" vulns", item.get("vulns", [])):
                fix_versions = vuln.get("fix_versions", [])
                package = item.get("name", "package")
                reports.append(
                    {
                        "ecosystem": "python",
                        "package": item.get("name"),
                        "version": item.get("version"),
                        "id": vuln.get("id"),
                        "severity": vuln.get("severity", "unknown"),
                        "fix_command": f"pip install {package}=={fix_versions[0]}"
                        if fix_versions
                        else f"pip install --upgrade {package}",
                    }
                )
    return {
        "available": True,
        "requirements_files": [p.name for p in files],
        "findings": reports,
    }


def _npm_audit(repo):
    lock = repo / "package-lock.json"
    if not lock.exists():
        return {
            "available": False,
            "findings": [],
            "note": "No package-lock.json found.",
        }
    if not shutil.which("npm"):
        return {"available": False, "findings": [], "note": "npm is not installed."}
    with tempfile.TemporaryDirectory() as temp:
        isolated = Path(temp)
        shutil.copyfile(repo / "package.json", isolated / "package.json")
        shutil.copyfile(lock, isolated / "package-lock.json")
        code, out, err = _run(
            [
                "npm",
                "audit",
                "--json",
                "--ignore-scripts",
                "--no-fund",
                "--registry=https://registry.npmjs.org/",
            ],
            isolated,
        )
    if code not in (0, 1):
        return {
            "available": False,
            "findings": [],
            "note": "npm audit could not produce a report.",
        }
    try:
        payload = json.loads(out or "{}")
    except json.JSONDecodeError:
        payload = {}
    findings = []
    for package, item in payload.get("vulnerabilities", {}).items():
        fix = item.get("fixAvailable")
        command = "npm audit fix" if fix else "Review package upgrade manually"
        findings.append(
            {
                "ecosystem": "npm",
                "package": package,
                "severity": item.get("severity", "unknown"),
                "via": [
                    v.get("title", "") if isinstance(v, dict) else v
                    for v in item.get("via", [])
                ],
                "fix_command": command,
            }
        )
    return {"available": True, "findings": findings, "exit_code": code}


def _trivy(repo):
    if not shutil.which("trivy"):
        return {
            "available": False,
            "findings": [],
            "note": "Trivy is not installed (optional).",
        }
    code, out, err = _run(
        ["trivy", "fs", "--scanners", "vuln", "--format", "json", str(repo)], repo, 600
    )
    try:
        payload = json.loads(out or "{}")
    except json.JSONDecodeError:
        payload = {}
    findings = []
    for result in payload.get("Results", []):
        for vuln in result.get("Vulnerabilities", []) or []:
            findings.append(
                {
                    "ecosystem": "trivy",
                    "package": vuln.get("PkgName"),
                    "id": vuln.get("VulnerabilityID"),
                    "severity": vuln.get("Severity", "unknown"),
                    "fix_command": f"Upgrade {vuln.get('PkgName')} to {vuln.get('FixedVersion')}"
                    if vuln.get("FixedVersion")
                    else "Review package manually",
                }
            )
    return {"available": True, "findings": findings, "exit_code": code}


def audit_dependencies(path):
    repo = Path(path).expanduser().resolve(strict=True)
    if not repo.is_dir():
        raise ValueError("Dependency audit path must be a directory.")
    reports = {
        "python": _pip_audit(repo),
        "node": _npm_audit(repo),
        "trivy": _trivy(repo),
    }
    findings = [f for section in reports.values() for f in section.get("findings", [])]
    counts = {
        severity: sum(
            1
            for item in findings
            if str(item.get("severity", "unknown")).lower() == severity
        )
        for severity in ("critical", "high", "medium", "low", "unknown")
    }
    verdict = (
        "malicious"
        if counts.get("critical", 0) or counts.get("high", 0)
        else ("suspicious" if findings else "clean")
    )
    if not any(section.get("available") for section in reports.values()):
        verdict = "unknown"
    result = {"verdict": verdict, "findings_by_severity": counts, "reports": reports}
    ActionLog(os.getenv("AEGIS_DB", "aegis.db")).record_scan(
        "audit_dependencies",
        hashlib.sha256(str(repo).encode()).hexdigest(),
        "findings" if findings else "no findings reported",
    )
    return result
