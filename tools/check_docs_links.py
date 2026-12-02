"""Validate local Markdown links without making network requests."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LINK = re.compile(r"(?<!!)\[[^\]]*\]\(([^)]+)\)")


def main() -> int:
    problems = []
    for md in ROOT.rglob("*.md"):
        if any(part in {".git", "node_modules", ".venv"} for part in md.parts):
            continue
        text = md.read_text(encoding="utf-8", errors="replace")
        for raw in LINK.findall(text):
            link = raw.strip().split()[0].strip("<>")
            if link.startswith(("https://", "http://", "mailto:", "#")):
                continue
            target = (md.parent / link.split("#", 1)[0]).resolve()
            if not target.exists():
                problems.append(f"{md.relative_to(ROOT)}: missing {link}")
    if problems:
        print("\n".join(problems))
        return 1
    print("Local Markdown links resolve.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
