"""Heuristic, count-only preflight for tracked and ordinary untracked files.

This supplements, but does not replace, Gitleaks, TruffleHog, human review, or
credential rotation. It intentionally never prints matching content.
"""

from __future__ import annotations

import re
import subprocess
import math
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECRET = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|"
    r"\b(?:sk-ant-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{25,}|"
    r"AIza[0-9A-Za-z_-]{35,})\b"
)
PERSONAL_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
WINDOWS_HOME = re.compile(r"(?i)\b[A-Z]:\\Users\\(?!user(?:\\|\b)|<)[^\\\s]+")
SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b[A-Z0-9_]*(?:API_KEY|ACCESS_TOKEN|REFRESH_TOKEN|PHONE_API_TOKEN|SECRET|PASSWORD|CREDENTIAL)[A-Z0-9_]*\b"
    r"[\"']?[ \t]*[:=][ \t]*[\"']?([A-Za-z0-9+/=_-]{24,})"
)
FORBIDDEN_SUFFIXES = {
    ".db",
    ".sqlite",
    ".sqlite3",
    ".log",
    ".wav",
    ".ogg",
    ".mp3",
    ".onnx",
    ".safetensors",
    ".gguf",
}
FORBIDDEN_TREE_DIRS = {".venv", "node_modules", ".next", ".mypy_cache", ".ruff_cache"}
PLACEHOLDER_EMAIL_DOMAINS = (
    "example.com",
    "example.net",
    "example.org",
    "example.test",
    "example.invalid",
)


def _files(root: Path = ROOT) -> list[Path]:
    result = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard", "-z"],
        cwd=root,
        capture_output=True,
        check=True,
    )
    paths = []
    for raw in result.stdout.split(b"\0"):
        if not raw:
            continue
        path = root / raw.decode("utf-8", "replace")
        if path.is_file() and not any(
            x.lower()
            in {
                ".git",
                ".venv",
                "node_modules",
                ".next",
                ".mypy_cache",
                ".ruff_cache",
                "__pycache__",
            }
            for x in path.relative_to(root).parts
        ):
            paths.append(path)
    return paths


def _forbidden_paths(root: Path) -> set[Path]:
    found = set()
    for current, directories, files in os.walk(root, topdown=True):
        directories[:] = [name for name in directories if name != ".git"]
        denied = [name for name in directories if name.lower() in FORBIDDEN_TREE_DIRS]
        found.update(Path(current, name) for name in denied)
        directories[:] = [
            name for name in directories if name.lower() not in FORBIDDEN_TREE_DIRS
        ]
        for name in files:
            lower = name.lower()
            if (
                lower.endswith((".db", ".zip", ".7z"))
                or re.search(r"\.sqlite[^/]*$", lower)
                or re.search(r"\.tar[^/]*$", lower)
            ):
                found.add(Path(current, name))
    return found


def scan(root: Path = ROOT) -> dict[str, int]:
    counts = {
        "forbidden_files": 0,
        "secret_patterns": 0,
        "personal_emails": 0,
        "local_paths": 0,
    }
    counts["forbidden_files"] = len(_forbidden_paths(root))
    for path in _files(root):
        rel = path.relative_to(root)
        if (
            any(
                p.lower()
                in {
                    "data",
                    "quarantine",
                    "logs",
                    "screenshots",
                    "audio",
                    "browser_profile",
                }
                for p in rel.parts
            )
            and path.name != ".gitkeep"
        ):
            counts["forbidden_files"] += 1
        elif (
            path.suffix.lower() in FORBIDDEN_SUFFIXES
            and path.name != ".gitkeep"
            and not (
                path.name.lower().endswith((".db", ".zip", ".7z"))
                or re.search(r"\.(?:sqlite|tar)[^/]*$", path.name.lower())
            )
        ):
            counts["forbidden_files"] += 1
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeError, OSError):
            continue
        counts["secret_patterns"] += len(SECRET.findall(text))
        counts["secret_patterns"] += sum(
            _high_entropy(value) for value in SECRET_ASSIGNMENT.findall(text)
        )
        for address in PERSONAL_EMAIL.findall(text):
            if address.rsplit("@", 1)[-1].lower() not in PLACEHOLDER_EMAIL_DOMAINS:
                counts["personal_emails"] += 1
        counts["local_paths"] += len(WINDOWS_HOME.findall(text))
    return counts


def _high_entropy(value: str) -> int:
    if len(value) < 24:
        return 0
    frequencies = (value.count(char) / len(value) for char in set(value))
    entropy = -sum(frequency * math.log2(frequency) for frequency in frequencies)
    return int(entropy >= 4.0)


def main() -> int:
    counts = scan()
    for category, count in counts.items():
        print(f"{'PASS' if count == 0 else 'FAIL'} {category}: {count}")
    return int(any(counts.values()))


if __name__ == "__main__":
    raise SystemExit(main())
