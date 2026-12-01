import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from aegis.safety.approval import ApprovalGate
from aegis.safety.token_limit import TokenLimiter


class SafetyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.temp.name) / "test.db")

    def tearDown(self): self.temp.cleanup()

    def test_token_limit_counts_and_blocks(self):
        limiter = TokenLimiter(self.db, 10)
        self.assertTrue(limiter.can_start())
        limiter.record(SimpleNamespace(input_tokens=7, output_tokens=3))
        self.assertEqual(limiter.used_today(), 10)
        self.assertFalse(limiter.can_start())

    def test_approval_gate(self):
        async def confirmed(_): return True
        import asyncio
        self.assertTrue(asyncio.run(ApprovalGate(confirmed).approve("delete file")))


if __name__ == "__main__": unittest.main()
