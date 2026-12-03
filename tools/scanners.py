import os
import subprocess
from pathlib import Path


def _allowed_roots() -> list[Path]:
    configured = os.getenv("ALLOWED_SCAN_PATHS", "").strip()
    if not configured:
        # Preserve the dedicated repository mount for existing installations.
        configured = os.getenv("AEGIS_REPOS_PATH", "").strip()
    if not configured:
        raise ValueError("Set ALLOWED_SCAN_PATHS before scanning repositories")
    roots = []
    for item in configured.split(os.pathsep):
        if item.strip():
            try:
                roots.append(Path(item.strip()).expanduser().resolve(strict=True))
            except OSError as exc:
                raise ValueError(
                    "An allowed scan directory is missing or inaccessible"
                ) from exc
    if not roots or any(not root.is_dir() for root in roots):
        raise ValueError("ALLOWED_SCAN_PATHS must contain existing directories")
    return roots


def validate_scan_path(repo_path: str) -> Path:
    raw = Path(repo_path).expanduser()
    if ".." in raw.parts:
        raise ValueError("Path traversal is not allowed for repository scans")
    try:
        repo = raw.resolve(strict=True)
    except OSError as exc:
        raise ValueError("Repository path does not exist or is inaccessible") from exc
    if not repo.is_dir():
        raise ValueError("Repository path must be a directory")
    roots = _allowed_roots()
    if not any(repo == root or root in repo.parents for root in roots):
        raise ValueError("Repository path is outside ALLOWED_SCAN_PATHS")
    return repo


def _scan(binary: str, args: list[str], repo_path: str) -> str:
    repo = validate_scan_path(repo_path)
    try:
        completed = subprocess.run(
            [binary, *args, str(repo)],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
            cwd=str(repo),
            env={"PATH": os.environ.get("PATH", "")},
        )
    except FileNotFoundError:
        return f"{binary} is not installed or not available on PATH. Install it before scanning."
    except subprocess.TimeoutExpired:
        return (
            f"{binary} scan timed out after 300 seconds. No further action was taken."
        )
    output = (completed.stdout + "\n" + completed.stderr).strip()
    return f"Exit code: {completed.returncode}\nUntrusted scanner output:\n{output[:20000]}"


def gitleaks(repo_path: str) -> str:
    return _scan(
        "gitleaks",
        ["dir", "--redact", "--report-format", "json"],
        repo_path,
    )


def semgrep(repo_path: str) -> str:
    return _scan("semgrep", ["scan", "--config", "auto", "--json"], repo_path)


def scan_secrets(path: str) -> str:
    """Phase 1 public interface for the Gitleaks scanner."""
    return gitleaks(path)


def scan_code(path: str) -> str:
    """Phase 1 public interface for the Semgrep scanner."""
    return semgrep(path)
