import os
import subprocess
from pathlib import Path


def _scan(binary: str, args: list[str], repo_path: str) -> str:
    repo = Path(repo_path).expanduser().resolve(strict=True)
    if not repo.is_dir():
        raise ValueError("Repository path must be a directory")
    completed = subprocess.run(
        [binary, *args, str(repo)],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
        cwd=str(repo),
        env={"PATH": os.environ.get("PATH", "")},
    )
    output = (completed.stdout + "\n" + completed.stderr).strip()
    return f"Exit code: {completed.returncode}\nUntrusted scanner output:\n{output[:20000]}"


def gitleaks(repo_path: str) -> str:
    return _scan(
        "gitleaks",
        ["detect", "--no-git", "--redact", "--report-format", "json"],
        repo_path,
    )


def semgrep(repo_path: str) -> str:
    return _scan("semgrep", ["scan", "--config", "auto", "--json"], repo_path)
