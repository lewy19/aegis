import tempfile
import unittest
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from aegis.safety.approval import ApprovalGate, _expiry_seconds
from aegis.safety.action_log import ActionLog
from aegis.safety.token_limit import TokenLimiter


class SafetyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.temp.name) / "test.db")

    def tearDown(self):
        self.temp.cleanup()

    def test_token_limit_counts_and_blocks(self):
        limiter = TokenLimiter(self.db, 10)
        self.assertTrue(limiter.can_start())
        limiter.record(SimpleNamespace(input_tokens=7, output_tokens=3))
        self.assertEqual(limiter.used_today(), 10)
        self.assertFalse(limiter.can_start())

    def test_approval_gate(self):
        gate = ApprovalGate(ActionLog(self.db))
        invoked = []
        result = gate.request(
            "delete_event",
            {"event_id": "e1"},
            lambda **args: invoked.append(args) or "deleted",
        )
        approval_id = next(iter(gate.pending))
        self.assertIn("awaiting", result)
        self.assertEqual(invoked, [])
        self.assertEqual(gate.decide(approval_id, True), "deleted")
        self.assertEqual(invoked, [{"event_id": "e1"}])

    def test_approval_details_tampering_invalidates_action(self):
        gate = ApprovalGate(ActionLog(self.db))
        invoked = []
        gate.request(
            "delete_event",
            {"event_id": "one"},
            lambda **kw: invoked.append(kw),
            {"event_id": "one", "title": "exact title"},
        )
        approval_id = next(iter(gate.pending))
        gate.pending[approval_id][1]["event_id"] = "two"
        self.assertIn("invalidated", gate.decide(approval_id, True).lower())
        self.assertEqual(invoked, [])

    def test_concurrent_double_approval_executes_once(self):
        gate = ApprovalGate(ActionLog(self.db))
        invoked = []
        gate.request(
            "send_email",
            {"draft_id": "draft-1"},
            lambda **kw: invoked.append(kw) or "sent",
        )
        approval_id = next(iter(gate.pending))
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: gate.decide(approval_id, True), range(2)))
        self.assertEqual(invoked, [{"draft_id": "draft-1"}])
        self.assertEqual(sum("sent" in result for result in results), 1)

    def test_approval_expiry_defaults_safely_and_keeps_minimum(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(_expiry_seconds(), 300)
        with patch.dict(os.environ, {"APPROVAL_EXPIRY_SECONDS": "invalid"}):
            self.assertEqual(_expiry_seconds(), 300)
        with patch.dict(os.environ, {"APPROVAL_EXPIRY_SECONDS": "10"}):
            self.assertEqual(_expiry_seconds(), 60)


if __name__ == "__main__":
    unittest.main()
