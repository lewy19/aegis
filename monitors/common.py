"""Shared configuration and subprocess helpers for local monitors."""

import json
import os
import subprocess
from pathlib import Path


def configured_paths(name):
    raw = os.getenv(name, "")
    return [
        Path(value.strip().strip('"')).expanduser().resolve()
        for value in raw.split(os.pathsep)
        if value.strip()
    ]


def allowed_repo_paths():
    paths = configured_paths("REPO_PATHS")
    work_paths = configured_paths("WORK_REPO_PATHS")
    allow_work = os.getenv("WORK_MODE_ENABLED", "false").lower() == "true"
    if not allow_work:
        paths = [
            path
            for path in paths
            if not any(
                path == work or work in path.parents or path in work.parents
                for work in work_paths
            )
        ]
    return [path for path in paths if path.is_dir()]


def run_json(argv, cwd=None, timeout=300):
    """Run a fixed scanner executable with an argument vector; never use a shell."""
    result = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env={"PATH": os.environ.get("PATH", "")},
    )
    raw = result.stdout.strip()
    if not raw:
        return result.returncode, None, (result.stderr or "")[:1000]
    try:
        return result.returncode, json.loads(raw), ""
    except json.JSONDecodeError:
        return result.returncode, None, "scanner returned non-JSON output"


def severity_from(value, fallback="medium"):
    word = str(value or "").lower()
    return {
        "critical": "critical",
        "high": "high",
        "error": "high",
        "moderate": "medium",
        "warning": "medium",
        "low": "low",
        "info": "info",
    }.get(word, fallback)
