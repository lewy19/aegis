"""Block common local-data files from entering Git's index."""

from __future__ import annotations

import subprocess


DENIED_PARTS = {
    "data",
    "logs",
    "screenshots",
    "audio",
    "quarantine",
    "browser_profile",
    "node_modules",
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


def blocked(path: str) -> bool:
    parts = path.replace("\\", "/").lower().split("/")
    name = parts[-1]
    if name in {".env.example", ".gitkeep"}:
        return False
    if name in DENIED_NAMES or name.startswith(".env."):
        return True
    return bool(
        DENIED_PARTS.intersection(parts)
        or any(name.endswith(s) for s in DENIED_SUFFIXES)
    )


def main() -> int:
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "-z"],
        check=True,
        capture_output=True,
    )
    paths = [
        part.decode("utf-8", "replace") for part in result.stdout.split(b"\0") if part
    ]
    unsafe = [path for path in paths if blocked(path)]
    if unsafe:
        print("Refusing staged runtime or credential files:")
        print("\n".join(f"  {path}" for path in unsafe))
        print("Remove them from the index and store them outside the repository.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
