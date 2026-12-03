"""Block common local-data files from entering Git's index."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path


DENIED_PARTS = {
    "data",
    "logs",
    "screenshots",
    "audio",
    "quarantine",
    "browser_profile",
    "node_modules",
    ".venv",
    ".next",
    ".mypy_cache",
    ".ruff_cache",
}
DENIED_SUFFIXES = {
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
DENIED_NAMES = {"credentials.json", "token.json", ".env"}
DENIED_TREE_DIRS = {".venv", "node_modules", ".next", ".mypy_cache", ".ruff_cache"}


def _archive_or_database(name: str) -> bool:
    name = name.lower()
    return (
        name.endswith((".zip", ".7z"))
        or bool(re.search(r"\.tar[^/]*$", name))
        or name.endswith(".db")
        or bool(re.search(r"\.sqlite[^/]*$", name))
    )


def blocked(path: str) -> bool:
    parts = path.replace("\\", "/").lower().split("/")
    name = parts[-1]
    if name in {".env.example", ".gitkeep"}:
        return False
    if name in DENIED_NAMES or name.startswith(".env."):
        return True
    return bool(
        DENIED_PARTS.intersection(parts)
        or _archive_or_database(name)
        or any(name.endswith(s) for s in DENIED_SUFFIXES)
    )


def forbidden_directories(root: Path) -> list[str]:
    found = []
    for current, directories, _files in os.walk(root, topdown=True):
        directories[:] = [name for name in directories if name != ".git"]
        denied = [name for name in directories if name.lower() in DENIED_TREE_DIRS]
        found.extend(str(Path(current, name).relative_to(root)) for name in denied)
        directories[:] = [
            name for name in directories if name.lower() not in DENIED_TREE_DIRS
        ]
    return found


def main() -> int:
    root = Path(
        subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    )
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "-z"],
        check=True,
        capture_output=True,
    )
    paths = [
        part.decode("utf-8", "replace") for part in result.stdout.split(b"\0") if part
    ]
    unsafe = [path for path in paths if blocked(path)]
    unsafe.extend(forbidden_directories(root))
    if unsafe:
        print("Refusing staged files or local directories that are unsafe to release:")
        print("\n".join(f"  {path}" for path in unsafe))
        print("Remove them from the index and store them outside the repository.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
