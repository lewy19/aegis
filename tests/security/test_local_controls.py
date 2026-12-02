import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from aegis import maintenance
from aegis.maintenance import cleanup_retained_data, wipe_data
from aegis.safety.action_log import ActionLog
from aegis.safety.approval import ApprovalGate


class LocalControlTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.temp.name) / "actions.db")

    def tearDown(self):
        self.temp.cleanup()

    def test_approval_id_is_single_use_and_bound_to_displayed_details(self):
        gate = ApprovalGate(ActionLog(self.db))
        actions = []
        gate.request(
            "send_email",
            {"draft_id": "draft-1"},
            lambda **args: actions.append(args) or "sent",
            {"to": "owner@example.invalid", "subject": "Exact", "body": "Exact body"},
        )
        request_id = next(iter(gate.pending))
        gate.pending_display[request_id]["body"] = "changed"
        self.assertIn("invalidated", gate.decide(request_id, True).lower())
        self.assertEqual(actions, [])
        self.assertIn("already handled", gate.decide(request_id, True))

    def test_action_hash_chain_detects_edit_delete_and_reorder(self):
        for tamper in ("edit", "delete", "reorder"):
            path = str(Path(self.temp.name) / f"{tamper}.db")
            log = ActionLog(path)
            for number in range(1, 4):
                log.record("event", {"id": number}, f"result-{number}")
            self.assertTrue(log.verify_chain())
            with closing(sqlite3.connect(path)) as db:
                with db:
                    db.execute("DROP TRIGGER actions_no_update")
                    db.execute("DROP TRIGGER actions_no_delete")
                    if tamper == "edit":
                        db.execute("UPDATE actions SET result='tampered' WHERE id=1")
                    elif tamper == "delete":
                        db.execute("DELETE FROM actions WHERE id=2")
                    else:
                        db.execute("UPDATE actions SET id=99 WHERE id=1")
                        db.execute("UPDATE actions SET id=1 WHERE id=2")
                        db.execute("UPDATE actions SET id=2 WHERE id=99")
            self.assertFalse(log.verify_chain(), tamper)

    def test_retention_prunes_api_rows_but_keeps_action_log(self):
        api_db = str(Path(self.temp.name) / "phone.db")
        with closing(sqlite3.connect(api_db)) as db:
            with db:
                db.execute(
                    "CREATE TABLE api_requests(at INTEGER,client TEXT,path TEXT,outcome TEXT)"
                )
                db.execute("INSERT INTO api_requests VALUES(1,'c','/x','accepted')")
        log = ActionLog(self.db)
        log.record("x", {}, "y")
        with (
            patch.object(maintenance, "ROOT", Path(self.temp.name)),
            patch.dict(os.environ, {"PHONE_API_DB": api_db, "AEGIS_DB": self.db}),
        ):
            cleanup_retained_data(days=1)
        with closing(sqlite3.connect(api_db)) as db:
            self.assertEqual(
                db.execute("SELECT count(*) FROM api_requests").fetchone()[0], 0
            )
        self.assertTrue(log.verify_chain())

    def test_wipe_requires_exact_confirmation_and_stays_within_project(self):
        with self.assertRaises(ValueError):
            wipe_data("yes")
        isolated_root = Path(self.temp.name) / "project"
        isolated_root.mkdir()
        (isolated_root / "data" / "quarantine").mkdir(parents=True)
        private = isolated_root / ".env"
        private.write_text("keep")
        with (
            patch.object(maintenance, "ROOT", isolated_root),
            patch.dict(
                os.environ, {"AEGIS_DB": str(Path(self.temp.name) / "outside.db")}
            ),
        ):
            removed = wipe_data("WIPE-AEGIS-DATA")
        self.assertIn(
            "data/quarantine/*", [item.replace("\\", "/") for item in removed]
        )
        self.assertEqual(private.read_text(), "keep")


if __name__ == "__main__":
    unittest.main()
