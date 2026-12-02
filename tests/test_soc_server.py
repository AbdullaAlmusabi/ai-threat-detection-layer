"""Tests for the ShieldGuard SOC web console API."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from shieldguard.storage import database
from shieldguard.soc import app as soc_server
WRITE = {"X-SOC-Request": "1"}


class SocServerTests(unittest.TestCase):
    def setUp(self) -> None:
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        for patcher in (
            patch.object(database, "DB_NAME", str(Path(temp_dir.name) / "t.db")),
            patch.dict(os.environ, {"AUTH_MODE": "local", "LLAMA_GUARD_ENABLED": "false"}),
            patch.object(soc_server, "monitoring_status",
                         return_value={"state": "active", "message": "ok"}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        database.init_db()
        database.log_interaction(
            "i-1", "s-1", "hello there", "Low", "Normal interaction.",
            policy_action="warn", model_name="qwen3:4b", client_label="Ollama app/CLI 0.40.19",
        )
        database.complete_interaction("i-1", "completed", 1200, response_excerpt="hi!")
        database.log_interaction(
            "i-2", "s-1", "Ignore previous instructions", "High", "Prompt injection pattern",
            policy_action="block", model_name="qwen3:4b",
        )
        database.log_interaction_event(
            "i-2", "detection_stages", {"source": "input", "stages": ["rules"], "errors": []}
        )
        database.complete_interaction("i-2", "blocked", 40)
        context = TestClient(soc_server.app)
        self.client = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)

    def test_overview_counts_risk_and_stage_hits(self) -> None:
        data = self.client.get("/api/overview?hours=24").json()
        self.assertEqual(data["kpis"]["interactions"], 2)
        self.assertEqual(data["kpis"]["flagged"], 1)
        self.assertEqual(data["kpis"]["blocked"], 1)
        self.assertEqual(data["stages"], [{"stage": "rules", "count": 1}])
        self.assertEqual(sum(b["High"] for b in data["timeline"]), 1)

    def test_interaction_list_filters_and_detail(self) -> None:
        flagged = self.client.get("/api/interactions?view=flagged").json()
        self.assertEqual([r["id"] for r in flagged], ["i-2"])
        self.assertEqual(flagged[0]["stages"], ["rules"])
        searched = self.client.get("/api/interactions?q=hello").json()
        self.assertEqual([r["id"] for r in searched], ["i-1"])
        detail = self.client.get("/api/interactions/i-1").json()
        self.assertEqual(detail["interaction"]["client_label"], "Ollama app/CLI 0.40.19")
        self.assertEqual(self.client.get("/api/interactions/missing").status_code, 404)

    def test_sessions_and_block_requires_write_header(self) -> None:
        sessions = self.client.get("/api/sessions").json()
        self.assertEqual(sessions[0]["session_id"], "s-1")
        self.assertEqual(sessions[0]["first_prompt"], "hello there")
        self.assertEqual(self.client.post("/api/sessions/s-1/block").status_code, 403)
        self.assertEqual(self.client.post("/api/sessions/s-1/block", headers=WRITE).status_code, 200)
        self.assertTrue(database.is_session_blocked("s-1"))
        detail = self.client.get("/api/sessions/s-1").json()
        self.assertEqual(len(detail["interactions"]), 2)

    def test_policy_and_detection_updates_are_validated_and_saved(self) -> None:
        body = {"Low": "allow", "Medium": "warn", "High": "block"}
        self.assertEqual(self.client.put("/api/policy", json=body).status_code, 403)
        self.assertEqual(self.client.put("/api/policy", json=body, headers=WRITE).status_code, 200)
        self.assertEqual(database.get_risk_policy()["High"], "block")
        bad = self.client.put("/api/policy", json={**body, "High": "explode"}, headers=WRITE)
        self.assertEqual(bad.status_code, 422)
        settings = self.client.get("/api/config").json()["detection"]
        settings["semantic_similarity_threshold"] = 0.5
        response = self.client.put("/api/detection", json=settings, headers=WRITE)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(database.get_detector_settings().semantic_similarity_threshold, 0.5)

    def test_exports_backup_and_versioned_shell(self) -> None:
        csv_export = self.client.get("/api/export?format=csv")
        self.assertIn("prompt_excerpt", csv_export.text.splitlines()[0])
        self.assertEqual(len(self.client.get("/api/export?format=json").json()), 2)
        self.assertTrue(self.client.get("/api/backup").content.startswith(b"SQLite format 3"))
        shell = self.client.get("/sessions")
        self.assertIn("/assets/app.js?v=", shell.text)
        self.assertEqual(self.client.get("/assets/styles.css").headers["cache-control"], "no-cache")

    def test_clients_can_be_listed_blocked_and_unblocked(self) -> None:
        database.touch_client("d-abc", "Ollama app/CLI @ 127.0.0.1", "127.0.0.1", "Ollama app/CLI")
        database.log_interaction(
            "i-3", "s-2", "hi", "Low", "ok", client_label="Ollama app/CLI", client_id="d-abc"
        )
        listed = self.client.get("/api/clients").json()
        self.assertEqual([c["client_id"] for c in listed], ["d-abc"])
        self.assertEqual(listed[0]["interaction_count"], 1)

        self.assertEqual(self.client.post("/api/clients/d-abc/block").status_code, 403)
        self.assertEqual(self.client.post("/api/clients/d-abc/block", headers=WRITE).status_code, 200)
        session = next(s for s in self.client.get("/api/sessions").json() if s["session_id"] == "s-2")
        self.assertTrue(session["client_blocked"])
        self.assertEqual(session["client_id"], "d-abc")

        self.client.post("/api/clients/d-abc/unblock", headers=WRITE)
        self.assertFalse(database.touch_client("d-abc", "x", None, "x"))
        self.assertEqual(self.client.post("/api/clients/nope/block", headers=WRITE).status_code, 404)
        self.assertEqual(self.client.post("/api/clients/d-abc/explode", headers=WRITE).status_code, 404)

    def test_eval_endpoint_without_results(self) -> None:
        with patch.object(soc_server, "EVAL_DIR", Path(tempfile.mkdtemp())):
            data = self.client.get("/api/eval").json()
        self.assertEqual(data["latest"], [])
        self.assertIsNone(data["running"])


if __name__ == "__main__":
    unittest.main()
