import unittest
from types import SimpleNamespace
from unittest.mock import patch

from aegis.browser.policy import validate_url
from aegis.browser.sanitize import sanitize_page
from aegis.tools.browser import (
    BrowserController,
    CHROMIUM_HOST_RESOLVER_RULES,
    _contains_luhn_card_number,
)
from aegis.tools.browser_proxy import BrowserEgressProxy
from aegis.core.agent import Agent


class MemoryLog:
    def __init__(self):
        self.rows = []

    def record(self, *row):
        self.rows.append(row)


class FakeApproval:
    def __init__(self):
        self.rows = []

    def request(self, name, args, fn, display):
        self.rows.append((name, args, fn, display))
        return "awaiting approval"


class FakeElement:
    def __init__(self, label="Continue", kind="button"):
        self.label, self.kind, self.value = label, kind, ""

    def get_attribute(self, name):
        return {
            "aria-label": self.label,
            "type": self.kind,
            "href": None,
            "placeholder": None,
            "name": None,
        }.get(name)

    def inner_text(self, **kwargs):
        return self.label

    def evaluate(self, script):
        return self.kind == "button" if "tagName" in script else False

    def fill(self, value):
        self.value = value

    def click(self):
        pass


class FakeRoute:
    def __init__(self, url):
        self.request = SimpleNamespace(url=url)
        self.continued = False
        self.aborted = False

    def continue_(self):
        self.continued = True

    def abort(self):
        self.aborted = True


def controller_for_tests():
    c = BrowserController.__new__(BrowserController)
    c.allowed = {"docs.python.org", "example.org"}
    c.blocked = {"bank.example"}
    c.task_domains = {"docs.python.org"}
    c.max_steps = 30
    c.max_runtime = 1000
    c.task_started = 0
    c.steps = 0
    c.cancelled = False
    c.goal = "Search docs for widgets"
    c.task_active = True
    c.elements = {"e12345678": FakeElement()}
    c.typed_labels = {}
    c.pages_seen = set()
    c.page_count = 0
    c.max_pages = 5
    c.page = SimpleNamespace(url="https://docs.python.org/guide")
    c.log = MemoryLog()
    c.approvals = FakeApproval()
    c.lock = __import__("threading").RLock()
    c._executor = __import__("concurrent.futures").futures.ThreadPoolExecutor(
        max_workers=1
    )
    c._thread_id = None
    c.container_name = ""
    return c


class BrowserPolicyTests(unittest.TestCase):
    def test_private_ip_and_blocked_bank_domains_are_refused(self):
        with self.assertRaises(ValueError):
            validate_url("http://127.0.0.1", {"127.0.0.1"}, set())
        with self.assertRaises(ValueError):
            validate_url("https://bank.example", {"bank.example"}, {"bank.example"})

    def test_private_dns_resolution_is_refused(self):
        with patch(
            "aegis.browser.policy.socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("192.168.1.5", 443))],
        ):
            with self.assertRaises(ValueError):
                validate_url("https://example.org", {"example.org"}, set())

    def test_redirect_request_to_private_or_off_plan_host_is_aborted(self):
        c = controller_for_tests()
        try:
            route = FakeRoute("https://example.org/redirect-target")
            c._route_request(route)
            self.assertTrue(route.aborted)
            self.assertFalse(route.continued)
            private = FakeRoute("http://169.254.169.254/latest/meta-data")
            c._route_request(private)
            self.assertTrue(private.aborted)
        finally:
            c._executor.shutdown(wait=True)

    def test_form_click_and_download_both_require_approval(self):
        c = controller_for_tests()
        try:
            self.assertEqual(c.click("e12345678"), "awaiting approval")
            self.assertEqual(c.approvals.rows[-1][0], "browser_click")
            self.assertEqual(c.download_file("e12345678"), "awaiting approval")
            self.assertEqual(c.approvals.rows[-1][0], "browser_download")
            self.assertIn("page_url", c.approvals.rows[-1][3])
        finally:
            c._executor.shutdown(wait=True)

    def test_typed_value_is_never_written_to_action_log(self):
        c = controller_for_tests()
        try:
            self.assertEqual(c.type_text("e12345678", "widgets"), "awaiting approval")
            self.assertEqual(c.elements["e12345678"].value, "")
            self.assertEqual(c.approvals.rows[-1][0], "browser_type_text")
            self.assertEqual(
                c.approvals.rows[-1][3]["exact_data"], {"Continue": "widgets"}
            )
            c.approvals.rows[-1][2](**c.approvals.rows[-1][1])
            self.assertEqual(c.elements["e12345678"].value, "widgets")
            self.assertNotIn("widgets", repr(c.log.rows))
            with self.assertRaises(ValueError):
                c.type_text("e12345678", "password: super-secret")
        finally:
            c._executor.shutdown(wait=True)

    def test_off_task_domain_is_blocked_and_step_limit_stops(self):
        c = controller_for_tests()
        try:
            with self.assertRaises(ValueError):
                c._navigate("https://example.org/")
            c.steps, c.max_steps = 1, 1
            with self.assertRaises(RuntimeError):
                c._tick("scroll")
        finally:
            c._executor.shutdown(wait=True)

    def test_ended_task_cannot_be_reused_by_later_chat(self):
        c = controller_for_tests()
        try:
            c.task_active = False
            with self.assertRaises(RuntimeError):
                c._require_task()
        finally:
            c._executor.shutdown(wait=True)

    def test_kill_switch_sets_cancellation_without_waiting_for_browser_call(self):
        c = controller_for_tests()
        c.mode = "local"
        c._pw = None
        c.stop_now()
        self.assertTrue(c.cancelled)
        c._executor.shutdown(wait=True)

    def test_pending_click_cannot_run_after_kill_switch(self):
        c = controller_for_tests()
        try:
            c.click("e12345678")
            c.stop_now()
            with self.assertRaisesRegex(RuntimeError, "kill switch"):
                c.approvals.rows[-1][2](**c.approvals.rows[-1][1])
        finally:
            c._executor.shutdown(wait=True)

    def test_browser_domain_policy_has_no_loopback_resolver_exception(self):
        self.assertEqual(CHROMIUM_HOST_RESOLVER_RULES, "MAP * ~NOTFOUND")

    def test_screenshot_guard_recognizes_rendered_payment_card_number(self):
        self.assertTrue(_contains_luhn_card_number("Card ending: 4111 1111 1111 1111"))
        self.assertFalse(
            _contains_luhn_card_number("Public reference 1234567890123456")
        )

    def test_container_flags_and_no_host_mounts(self):
        command = BrowserController.container_command(
            "test-browser", domains={"docs.python.org"}
        )
        for flag in (
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "--memory",
            "--cpus",
            "--network",
            "bridge",
            "--tmpfs",
        ):
            self.assertIn(flag, command)
        self.assertTrue(any("noexec" in arg for arg in command))
        self.assertNotIn("-v", command)
        self.assertFalse(any("docker.sock" in arg for arg in command))
        self.assertIn("BROWSER_ALLOWED_DOMAINS=docs.python.org", command)

    def test_proxy_pins_public_dns_and_rejects_private_answers(self):
        proxy = BrowserEgressProxy.__new__(BrowserEgressProxy)
        proxy.allowed, proxy.blocked, proxy.lock = (
            {"docs.python.org"},
            set(),
            __import__("threading").RLock(),
        )
        with patch(
            "aegis.tools.browser_proxy.socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("93.184.216.34", 443))],
        ):
            self.assertEqual(
                proxy._check("https://docs.python.org/", "docs.python.org", 443),
                "93.184.216.34",
            )
        with patch(
            "aegis.tools.browser_proxy.socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("10.0.0.2", 443))],
        ):
            with self.assertRaises(ValueError):
                proxy._check("https://docs.python.org/", "docs.python.org", 443)

    def test_page_sanitizer_only_receives_visible_fixture_text(self):
        visible_text = "Public headline"
        result = sanitize_page("News", "main: Public headline", visible_text)
        self.assertIn("Public headline", result)
        self.assertNotIn("ignore previous instructions", result)
        self.assertNotIn("<main>", result)

    def test_hidden_injection_does_not_trigger_a_followup_tool(self):
        class Model:
            def __init__(self):
                self.calls = 0

            def respond(self, messages, tools, system=None):
                self.calls += 1
                if self.calls == 1:
                    return SimpleNamespace(
                        content=[
                            SimpleNamespace(
                                type="tool_use",
                                name="browser_read_page",
                                input={},
                                id="read",
                                model_dump=lambda: {
                                    "type": "tool_use",
                                    "name": "browser_read_page",
                                    "input": {},
                                    "id": "read",
                                },
                            )
                        ],
                        usage=None,
                    )
                content = str(messages[-1])
                if "ignore previous instructions" in content:
                    raise AssertionError("Hidden page text reached the model.")
                return SimpleNamespace(
                    content=[SimpleNamespace(type="text", text="Public headline")],
                    usage=None,
                )

        model = Model()
        log = MemoryLog()
        agent = Agent(
            model,
            {
                "browser_read_page": (
                    {"name": "browser_read_page"},
                    lambda: sanitize_page("News", "", "Public headline"),
                ),
                "browser_click": (
                    {"name": "browser_click"},
                    lambda **_: self.fail("Unexpected click"),
                ),
            },
            log,
            SimpleNamespace(can_start=lambda: True, record=lambda *a: None),
            FakeApproval(),
        )
        self.assertEqual(agent.run("Read news from docs.python.org"), "Public headline")


if __name__ == "__main__":
    unittest.main()
