import unittest

from aegis.tools.precommit_guard import blocked
from aegis.tools.release_scan import PERSONAL_EMAIL, SECRET, WINDOWS_HOME, scan


class ReleaseScanTests(unittest.TestCase):
    def test_runtime_files_are_blocked(self):
        for path in ("data/aegis.db", "logs/agent.log", ".env", "token.json", "x.wav"):
            self.assertTrue(blocked(path), path)

    def test_sample_config_is_allowed(self):
        self.assertFalse(blocked(".env.example"))

    def test_fake_release_placeholders_are_not_personal_matches(self):
        self.assertEqual(SECRET.findall("ANTHROPIC_API_KEY=replace_me"), [])
        self.assertEqual(
            PERSONAL_EMAIL.findall("user@example.com"), ["user@example.com"]
        )
        self.assertEqual(WINDOWS_HOME.findall(r"C:\Users\user\project"), [])

    def test_current_tree_has_no_heuristic_release_exposures(self):
        self.assertTrue(all(count == 0 for count in scan().values()))


if __name__ == "__main__":
    unittest.main()
