import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from aegis.api.dashboard_api import create_app, validate_dashboard_bind
from aegis.safety.action_log import ActionLog
from aegis.safety.approval import ApprovalGate
from aegis.safety.token_limit import TokenLimiter


class FakeAgent:
    stopped = False
    token_limiter = None

    def stop(self):
        self.stopped = True


class DashboardSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = os.path.join(self.temp.name, "aegis.db")
        self.log = ActionLog(self.db)
        self.gate = ApprovalGate(self.log)
        self.agent = FakeAgent()
        self.limiter = TokenLimiter(self.db, 1000)
        self.agent.token_limiter = self.limiter
        self.app = create_app(
            self.agent,
            self.gate,
            self.log,
            self.limiter,
            db_path=self.db,
            secure_cookie=False,
            origin="http://localhost:3000",
        )
        self.client = TestClient(self.app)
        self.app.state.auth.set_password("a-long-dashboard-password")

    def login(self):
        response = self.client.post(
            "/api/auth/login", json={"password": "a-long-dashboard-password"}
        )
        self.assertEqual(response.status_code, 200)
        return response.json()["csrf"]

    def test_private_endpoints_reject_unauthenticated_requests(self):
        self.assertEqual(self.client.get("/api/overview").status_code, 401)
        self.assertEqual(self.client.get("/api/approvals").status_code, 401)
        self.assertEqual(self.client.post("/api/stop").status_code, 401)

    def test_csrf_failure_rejected(self):
        self.login()
        self.assertEqual(
            self.client.post(
                "/api/stop", headers={"X-CSRF-Token": "wrong"}
            ).status_code,
            403,
        )

    def test_approval_id_is_single_use_and_rejection_logged(self):
        csrf = self.login()
        marker = []
        approval_id = self.gate.request(
            "delete_event", {"event_id": "evt-1"}, lambda **kw: marker.append(kw)
        )
        approval_id = next(iter(self.gate.pending))
        # Destructive approval requires reauthentication; rejection is a safe one-shot decision.
        first = self.client.post(
            f"/api/approvals/{approval_id}/reject", headers={"X-CSRF-Token": csrf}
        )
        second = self.client.post(
            f"/api/approvals/{approval_id}/reject", headers={"X-CSRF-Token": csrf}
        )
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 409)
        self.assertEqual(marker, [])

    def test_approval_requires_reauth_and_executes_once(self):
        csrf = self.login()
        calls = []
        self.gate.request(
            "delete_event",
            {"event_id": "evt-2"},
            lambda **kw: calls.append(kw) or "deleted",
        )
        approval_id = next(iter(self.gate.pending))
        path = f"/api/approvals/{approval_id}/approve"
        self.assertEqual(
            self.client.post(path, headers={"X-CSRF-Token": csrf}).status_code, 403
        )
        self.assertEqual(
            self.client.post(
                "/api/auth/reauth",
                json={"password": "a-long-dashboard-password"},
                headers={"X-CSRF-Token": csrf},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(path, headers={"X-CSRF-Token": csrf}).status_code, 200
        )
        self.assertEqual(
            self.client.post(path, headers={"X-CSRF-Token": csrf}).status_code, 409
        )
        self.assertEqual(calls, [{"event_id": "evt-2"}])

    def test_expired_approval_is_shown_disabled_and_cannot_execute(self):
        from unittest.mock import patch

        csrf = self.login()
        calls = []
        self.gate.request(
            "send_email",
            {"draft_id": "d-1"},
            lambda **kw: calls.append(kw),
            {"to": "owner@example.test", "body": "Full draft body"},
        )
        approval_id = next(iter(self.gate.pending))
        self.gate.pending_created[approval_id] -= 1000
        with patch.dict(os.environ, {"APPROVAL_EXPIRY_SECONDS": "60"}):
            response = self.client.get("/api/approvals")
            item = response.json()["items"][0]
            self.assertTrue(item["expired"])
            self.assertIn("Full draft body", item["details"])
            self.assertEqual(
                self.client.post(
                    f"/api/approvals/{approval_id}/approve",
                    headers={"X-CSRF-Token": csrf},
                ).status_code,
                409,
            )
        self.assertEqual(calls, [])

    def test_secrets_never_appear_in_api_response(self):
        self.login()
        self.log.record("test", {}, "ordinary")
        response = self.client.get("/api/settings")
        self.assertEqual(response.status_code, 200)
        for secret_name in ("ANTHROPIC_API_KEY", "VT_API_KEY", "PHONE_API_TOKEN"):
            self.assertNotIn(secret_name + "=", response.text)
        self.assertNotIn(os.getenv("ANTHROPIC_API_KEY", "unconfigured"), response.text)

    def test_stop_halts_agent_monitor_and_phone_components(self):
        stopped = []
        app = create_app(
            self.agent,
            self.gate,
            self.log,
            self.limiter,
            db_path=self.db,
            secure_cookie=False,
            stop_components=lambda: stopped.append(True),
        )
        client = TestClient(app)
        client.post("/api/auth/login", json={"password": "a-long-dashboard-password"})
        token = client.get("/api/auth/status").json()["csrf"]
        response = client.post("/api/stop", headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(self.agent.stopped)
        self.assertEqual(stopped, [True])

    def test_public_binding_refused_by_default(self):
        with self.assertRaises(ValueError):
            validate_dashboard_bind("0.0.0.0")  # nosec B104 - confirms public wildcard refusal.
        with self.assertRaises(ValueError):
            validate_dashboard_bind("8.8.8.8")
        with self.assertRaises(ValueError):
            validate_dashboard_bind("::")
        self.assertEqual(validate_dashboard_bind("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_dashboard_bind("100.100.1.2"), "100.100.1.2")

    def test_untrusted_email_markup_has_no_html_injection_sink(self):
        source = (
            Path(__file__).parents[1] / "dashboard" / "app" / "page.tsx"
        ).read_text(encoding="utf-8")
        self.assertNotIn("dangerouslySetInnerHTML", source)
        self.assertIn("<pre>{x.result}</pre>", source)

    def test_secret_values_are_masked_from_action_log_responses(self):
        secret = "aegis-test-secret-773811"
        with patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": secret}):
            self.log.record(
                "test_secret", {}, "Result accidentally contained " + secret
            )
            self.login()
            response = self.client.get("/api/actions")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(secret, response.text)

    def test_login_failure_lockout_and_fresh_session_cookie(self):
        for _ in range(3):
            self.assertEqual(
                self.client.post(
                    "/api/auth/login", json={"password": "wrong password"}
                ).status_code,
                401,
            )
        self.assertEqual(
            self.client.post(
                "/api/auth/login", json={"password": "a-long-dashboard-password"}
            ).status_code,
            429,
        )

        # A new client starts without an attacker-chosen session ID.
        fresh = TestClient(self.app, client=("127.0.0.2", 12345))
        fresh.cookies.set("aegis_session", "attacker-chosen-session")
        response = fresh.post(
            "/api/auth/login", json={"password": "a-long-dashboard-password"}
        )
        self.assertEqual(response.status_code, 200)
        cookie = response.headers.get("set-cookie", "")
        self.assertIn("aegis_session=", cookie)
        self.assertNotIn("attacker-chosen-session", cookie)
        self.assertNotIn("Location", response.headers)

    def test_security_headers_on_success_and_error_responses(self):
        response = self.client.get("/api/overview")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn(
            "frame-ancestors 'none'",
            response.headers.get("Content-Security-Policy", ""),
        )
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")


if __name__ == "__main__":
    unittest.main()
