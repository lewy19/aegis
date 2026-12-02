"""Scheduled, read-only secret/code/dependency hygiene scans."""

from pathlib import Path

from aegis.monitor.findings import Finding
from aegis.monitors.common import allowed_repo_paths, run_json, severity_from


def scan_repositories(paths=None):
    findings = []
    for repo in paths if paths is not None else allowed_repo_paths():
        repo = Path(repo).resolve(strict=True)
        if not repo.is_dir():
            continue
        _gitleaks(repo, findings)
        _semgrep(repo, findings)
        _pip_audit(repo, findings)
        _npm_audit(repo, findings)
    return findings


def _gitleaks(repo, findings):
    try:
        code, rows, error = run_json(
            ["gitleaks", "detect", "--no-git", "--redact", "--report-format", "json"],
            repo,
            300,
        )
        if error and code not in (0, 1):
            raise RuntimeError(error)
        for row in rows if isinstance(rows, list) else []:
            rule = str(row.get("RuleID", "secret"))[:100]
            path = str(row.get("File", ""))[:300]
            line = row.get("StartLine")
            digest = str(row.get("Fingerprint", ""))[:160]
            findings.append(
                Finding(
                    "repo_hygiene",
                    "gitleaks:" + rule,
                    "high",
                    "Potential secret detected",
                    "Gitleaks found a new potential secret. Verify the file and rotate any exposed credential.",
                    {
                        "repo": str(repo),
                        "file": path,
                        "line": line,
                        "fingerprint": digest,
                    },
                    identity=[str(repo), rule, path, line, digest],
                )
            )
    except Exception as exc:
        findings.append(_failure(repo, "gitleaks", exc))


def _semgrep(repo, findings):
    try:
        code, data, error = run_json(
            ["semgrep", "scan", "--config", "auto", "--json", "--quiet"], repo, 300
        )
        if error:
            raise RuntimeError(error)
        for item in data.get("results", []) if isinstance(data, dict) else []:
            check = str(item.get("check_id", "pattern"))[:180]
            extra = item.get("extra", {})
            path = str(item.get("path", ""))[:300]
            line = item.get("start", {}).get("line")
            sev = severity_from(extra.get("severity"), "medium")
            findings.append(
                Finding(
                    "repo_hygiene",
                    "semgrep:" + check,
                    sev,
                    "New insecure code pattern",
                    "Semgrep detected a code pattern that may need review.",
                    {"repo": str(repo), "file": path, "line": line, "rule": check},
                    identity=[str(repo), check, path, line],
                )
            )
    except Exception as exc:
        findings.append(_failure(repo, "semgrep", exc))


def _pip_audit(repo, findings):
    # requirements files are static inputs; pyproject build backends are not invoked.
    manifests = list(repo.glob("requirements*.txt"))
    for manifest in manifests[:20]:
        try:
            if manifest.name.startswith("requirements"):
                argv = ["pip-audit", "--format", "json", "-r", str(manifest)]
            code, data, error = run_json(argv, repo, 300)
            if error and code not in (0, 1):
                raise RuntimeError(error)
            deps = (
                data
                if isinstance(data, list)
                else data.get("dependencies", [])
                if isinstance(data, dict)
                else []
            )
            for dependency in deps:
                for vuln in dependency.get("vulns", []) or []:
                    package = str(dependency.get("name", "unknown"))[:120]
                    vuln_id = str(vuln.get("id", "unknown"))[:100]
                    fixes = [
                        str(value)[:60] for value in vuln.get("fix_versions", [])[:8]
                    ]
                    findings.append(
                        Finding(
                            "repo_hygiene",
                            "pip-audit:" + vuln_id,
                            "high",
                            "Vulnerable Python dependency",
                            "A Python dependency has a published vulnerability.",
                            {
                                "repo": str(repo),
                                "manifest": manifest.name,
                                "package": package,
                                "vulnerability": vuln_id,
                                "fix_versions": fixes,
                            },
                            identity=[str(repo), package, vuln_id],
                        )
                    )
        except Exception as exc:
            findings.append(_failure(repo, "pip-audit:" + manifest.name, exc))


def _npm_audit(repo, findings):
    if not (repo / "package-lock.json").is_file():
        return
    try:
        code, data, error = run_json(
            ["npm", "audit", "--json", "--omit=dev"], repo, 300
        )
        if error and code not in (0, 1):
            raise RuntimeError(error)
        vulnerabilities = (
            data.get("vulnerabilities", {}) if isinstance(data, dict) else {}
        )
        for package, item in vulnerabilities.items():
            severity = severity_from(item.get("severity"), "medium")
            fix = item.get("fixAvailable")
            findings.append(
                Finding(
                    "repo_hygiene",
                    "npm-audit:" + str(package)[:120],
                    severity,
                    "Vulnerable Node dependency",
                    "npm audit reported a dependency advisory.",
                    {
                        "repo": str(repo),
                        "package": str(package)[:120],
                        "severity": severity,
                        "fix_available": bool(fix),
                    },
                    identity=[str(repo), package, item.get("range", "")],
                )
            )
    except Exception as exc:
        findings.append(_failure(repo, "npm-audit", exc))


def _failure(repo, monitor, exc):
    return Finding(
        "repo_hygiene",
        "monitor_error:" + monitor,
        "high",
        "Repository monitor failed",
        "A configured scanner did not complete; monitoring coverage is reduced.",
        {"repo": str(repo), "monitor": monitor, "error_type": type(exc).__name__},
        identity=[str(repo), monitor, type(exc).__name__],
    )
