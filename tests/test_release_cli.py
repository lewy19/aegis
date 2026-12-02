import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aegis.cli import RISKY_DEFAULTS, diagnose, initialize


class ReleaseCliTests(unittest.TestCase):
    def test_init_uses_private_file_and_safe_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = initialize(Path(tmp), input_fn=lambda _: "", secret_fn=lambda _: "")
            text = path.read_text(encoding="utf-8")
            for key, value in RISKY_DEFAULTS.items():
                self.assertIn(f"{key}={value}\n", text)
            self.assertIn("PHONE_API_TOKEN=", text)
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_init_refuses_to_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".env"
            path.write_text("keep", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                initialize(Path(tmp))
            self.assertEqual(path.read_text(encoding="utf-8"), "keep")

    def test_doctor_flags_world_readable_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".env"
            path.write_text("x=y", encoding="utf-8")
            if os.name == "posix":
                path.chmod(0o644)
                results = diagnose(Path(tmp), env={"DASHBOARD_BIND": "127.0.0.1"})
            else:
                from subprocess import CompletedProcess

                with patch(
                    "aegis.cli.subprocess.run",
                    return_value=CompletedProcess(
                        [], 0, stdout="Everyone:(R)\n", stderr=""
                    ),
                ):
                    results = diagnose(Path(tmp), env={"DASHBOARD_BIND": "127.0.0.1"})
            self.assertFalse(
                next(ok for name, ok, _ in results if name == ".env permissions")
            )

    def test_doctor_flags_public_dashboard_bind(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".env").write_text("x=y", encoding="utf-8")
            results = diagnose(Path(tmp), env={"DASHBOARD_BIND": "0.0.0.0"})
            self.assertFalse(
                next(ok for name, ok, _ in results if name == "dashboard bind")
            )

    def test_doctor_rejects_public_phone_api_bind(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".env").write_text("x=y", encoding="utf-8")
            results = diagnose(
                Path(tmp),
                env={
                    "DASHBOARD_BIND": "127.0.0.1",
                    "PHONE_API_ENABLED": "true",
                    "PHONE_API_BIND": "0.0.0.0",
                },
            )
            self.assertFalse(
                next(ok for name, ok, _ in results if name == "phone API bind")
            )

    def test_init_and_unconfigured_doctor_do_not_make_network_calls(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch(
                "aegis.cli.urllib.request.urlopen",
                side_effect=AssertionError("unexpected network"),
            ),
        ):
            initialize(Path(tmp), input_fn=lambda _: "", secret_fn=lambda _: "")
            diagnose(Path(tmp), env={})


if __name__ == "__main__":
    unittest.main()
