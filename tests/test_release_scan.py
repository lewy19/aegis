import unittest
import tempfile
import subprocess
from pathlib import Path

from aegis.tools.precommit_guard import blocked, forbidden_directories
from aegis.tools.release_scan import PERSONAL_EMAIL, SECRET, WINDOWS_HOME, scan


class ReleaseScanTests(unittest.TestCase):
    def test_runtime_files_are_blocked(self):
        for path in (
            "data/aegis.db",
            "logs/agent.log",
            ".env",
            "token.json",
            "x.wav",
            "nested/state.db",
            "nested/a.sqlite-wal",
            "nested/archive.zip",
            "nested/archive.7z",
            "nested/archive.tar",
            "nested/archive.tar.gz",
        ):
            self.assertTrue(blocked(path), path)

    def test_sample_config_is_allowed(self):
        self.assertFalse(blocked(".env.example"))

    def test_fake_release_placeholders_are_not_personal_matches(self):
        self.assertEqual(SECRET.findall("ANTHROPIC_API_KEY=replace_me"), [])
        self.assertEqual(
            PERSONAL_EMAIL.findall("user@example.com"), ["user@example.com"]
        )
        self.assertEqual(WINDOWS_HOME.findall(r"C:\Users\user\project"), [])

    def test_forbidden_local_directories_are_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in (
                ".venv",
                "node_modules",
                ".next",
                ".mypy_cache",
                ".ruff_cache",
            ):
                (root / "nested" / name).mkdir(parents=True, exist_ok=True)
            found = forbidden_directories(root)
        self.assertEqual(len(found), 5)

    def test_release_scan_flags_archives_databases_and_forbidden_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "tracked.txt").write_text("placeholder", encoding="utf-8")
            (root / "nested").mkdir()
            for name in (
                "backup.zip",
                "backup.tar.zst",
                "state.sqlite-wal",
                "aegis.db",
            ):
                (root / "nested" / name).write_bytes(b"test")
            (root / "node_modules").mkdir()
            self.assertGreater(scan(root)["forbidden_files"], 0)

    def test_current_tree_scan_uses_git_tracked_and_nonignored_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "README.md").write_text("Aegis placeholder docs", encoding="utf-8")
            self.assertTrue(all(count == 0 for count in scan(root).values()))

    def test_release_archive_target_uses_committed_head_only(self):
        makefile = Path(__file__).resolve().parents[1] / "Makefile"
        content = makefile.read_text(encoding="utf-8")
        target = content.split("release-archive:", 1)[1]
        self.assertIn("git archive --format=zip", target)
        self.assertIn("HEAD", target)
        self.assertNotIn("git add", target)
        ignore = makefile.with_name(".gitignore").read_text(encoding="utf-8")
        for pattern in ("*.zip", "*.7z", "*.tar", "*.tar.gz"):
            self.assertIn(pattern, ignore)


if __name__ == "__main__":
    unittest.main()
