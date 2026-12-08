"""Tests for the ShieldGuard SOC web console API."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from shieldguard.hosts import allowed_hosts
from shieldguard.storage import database
from shieldguard.soc import app as soc_server
from shieldguard.soc import garak_runs
WRITE = {"X-SOC-Request": "1"}


class SocTestCase(unittest.TestCase):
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
        soc_server._sessions.clear()
        soc_server._sign_in_state.update(failures=0, locked_until=0.0)
        context = TestClient(soc_server.app, base_url="http://127.0.0.1:8501")
        self.client = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        self.sign_in()

    def sign_in(self, username: str = "admin", password: str = "Admin", client=None):
        return (client or self.client).post(
            "/api/auth/login", json={"username": username, "password": password}, headers=WRITE)

    def fresh_client(self) -> TestClient:
        context = TestClient(soc_server.app, base_url="http://127.0.0.1:8501")
        client = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        return client


class SocServerTests(SocTestCase):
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

    def test_foreign_host_header_is_refused(self) -> None:
        """DNS rebinding: an attacker's domain resolving to 127.0.0.1 must not work."""
        evil = {"Host": "evil.example:8501"}
        self.assertEqual(self.client.get("/api/backup", headers=evil).status_code, 400)
        before = database.get_risk_policy()
        response = self.client.put(
            "/api/policy", headers={**evil, **WRITE},
            json={"Low": "allow", "Medium": "allow", "High": "allow"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(database.get_risk_policy(), before)
        response = self.client.get("/api/interactions", headers={"Host": "localhost:8501"})
        self.assertEqual(response.status_code, 200)

    def test_allowed_hosts_include_configured_names_but_never_wildcard(self) -> None:
        with patch.dict(os.environ, {
            "SOC_PUBLIC_URL": "https://soc.example.com",
            "SHIELDGUARD_ALLOWED_HOSTS": "*, host.docker.internal",
        }, clear=True):
            self.assertEqual(
                allowed_hosts(),
                ["127.0.0.1", "host.docker.internal", "localhost", "soc.example.com"],
            )

    def test_tool_permission_settings_can_be_changed(self) -> None:
        settings = self.client.get("/api/config").json()["detection"]
        self.assertEqual(settings["allowed_tools"], ["web_search", "web_fetch"])
        settings.update(allowed_tools=[" web_search ", "read_file", "read_file", ""], unlisted_tool_risk="Medium")
        self.assertEqual(self.client.put("/api/detection", json=settings, headers=WRITE).status_code, 200)
        saved = database.get_detector_settings()
        self.assertEqual((saved.allowed_tools, saved.unlisted_tool_risk), (("web_search", "read_file"), "Medium"))
        settings["allowed_tools"] = ["x" * 65]
        self.assertEqual(self.client.put("/api/detection", json=settings, headers=WRITE).status_code, 422)
        settings.pop("allowed_tools"); settings.pop("unlisted_tool_risk")
        self.assertEqual(self.client.put("/api/detection", json=settings, headers=WRITE).status_code, 200)
        self.assertEqual(database.get_detector_settings().allowed_tools, ("web_search", "read_file"))


    def test_every_data_route_requires_sign_in(self) -> None:
        anonymous = self.fresh_client()
        checked = 0
        for route in soc_server.app.routes:
            path = getattr(route, "path", "")
            if not path.startswith("/api/") or path.startswith("/api/auth/"):
                continue
            url = path.replace("{interaction_id}", "i-1").replace("{session_id}", "s-1") \
                .replace("{client_id}", "c-1").replace("{action}", "block")
            for method in route.methods - {"HEAD"}:
                with self.subTest(method=method, path=path):
                    response = anonymous.request(method, url, headers=WRITE, json={})
                    self.assertEqual(response.status_code, 401)
                    checked += 1
        self.assertGreaterEqual(checked, 15)
        self.assertEqual(anonymous.get("/_stcore/health").status_code, 200)
        self.assertEqual(anonymous.get("/api/auth/session").json()["signed_in"], False)

    def test_only_the_right_password_signs_in_and_sign_out_ends_the_session(self) -> None:
        other = self.fresh_client()
        self.assertEqual(self.sign_in("admin", "admin", other).status_code, 401)
        self.assertEqual(self.sign_in("Admin", "Admin", other).status_code, 401)
        self.assertEqual(other.get("/api/overview").status_code, 401)
        response = self.sign_in(client=other)
        self.assertEqual(response.status_code, 200)
        cookie = response.headers["set-cookie"]
        self.assertIn("soc_session=", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=strict", cookie)
        self.assertNotIn("Admin", response.text)
        self.assertEqual(other.get("/api/overview").status_code, 200)
        self.assertEqual(other.post("/api/auth/logout").status_code, 403)  # needs the SOC header
        self.assertEqual(other.post("/api/auth/logout", headers=WRITE).status_code, 200)
        self.assertEqual(other.get("/api/overview").status_code, 401)
        self.assertEqual(self.client.get("/api/overview").status_code, 200)  # other sessions stay

    def test_sign_in_needs_the_soc_header_and_uses_configured_login(self) -> None:
        other = self.fresh_client()
        no_header = other.post("/api/auth/login", json={"username": "admin", "password": "Admin"})
        self.assertEqual(no_header.status_code, 403)
        with patch.dict(os.environ, {"SOC_ADMIN_USERNAME": "it-admin", "SOC_ADMIN_PASSWORD": "Long-Passphrase-42"}):
            self.assertEqual(self.sign_in(client=other).status_code, 401)
            self.assertEqual(self.sign_in("it-admin", "Long-Passphrase-42", other).status_code, 200)
            self.assertFalse(other.get("/api/system").json()["default_password"])
        self.assertTrue(self.client.get("/api/system").json()["default_password"])

    def test_five_failed_sign_ins_lock_sign_in_for_a_minute(self) -> None:
        other = self.fresh_client()
        for _ in range(5):
            self.assertEqual(self.sign_in("admin", "wrong", other).status_code, 401)
        self.assertEqual(self.sign_in(client=other).status_code, 429)
        soc_server._sign_in_state["locked_until"] = 0.0  # the minute has passed
        self.assertEqual(self.sign_in(client=other).status_code, 200)

    def test_sign_ins_are_audited_and_the_admin_name_is_recorded(self) -> None:
        self.sign_in("admin", "wrong-guess", self.fresh_client())
        with database._connection() as conn:
            results = [row["record_id"] for row in conn.execute(
                "SELECT record_id FROM audit_chain WHERE record_type = 'admin_sign_in' ORDER BY sequence")]
        self.assertEqual(results, ["admin", "admin"])
        self.assertTrue(database.verify_audit_chain()["valid"])
        body = {"Low": "allow", "Medium": "warn", "High": "block"}
        self.client.put("/api/policy", json=body, headers=WRITE)
        self.assertTrue(database.get_policy_history(1)[0]["changed_by"].startswith("admin"))


class GarakRunTests(SocTestCase):
    """garak itself is never started here: the runner process is replaced."""

    def setUp(self) -> None:
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        patcher = patch.object(garak_runs, "GARAK_RUNS_DIR", Path(folder.name))
        patcher.start()
        self.addCleanup(patcher.stop)
        garak_runs._current.clear()
        self.addCleanup(garak_runs._current.clear)

    def start(self, preset: str = "quick"):
        return self.client.post("/api/garak/run", json={"preset": preset}, headers=WRITE)

    def test_garak_targets_the_gateway_and_only_one_run_at_a_time(self) -> None:
        with patch.object(garak_runs.subprocess, "Popen") as popen,                 patch.object(garak_runs.threading, "Thread"):
            popen.return_value.poll.return_value = None
            self.assertEqual(self.start().status_code, 200)
            command = popen.call_args.args[0]
            self.assertEqual(command[command.index("--target") + 1], "gateway")
            self.assertEqual(self.start().status_code, 409)
            self.assertIsNotNone(self.client.get("/api/garak").json()["running"])
        self.assertEqual(self.start("unknown").status_code, 400)

    def test_garak_needs_a_running_gateway(self) -> None:
        with patch.object(soc_server, "monitoring_status", return_value={"state": "bypassed"}),                 patch.object(garak_runs.subprocess, "Popen") as popen:
            self.assertEqual(self.start().status_code, 409)
            popen.assert_not_called()

    def test_summary_counts_only_garak_and_measures_detection_time(self) -> None:
        run = {"started_at": "2000-01-01T00:00:00+00:00", "ended_at": None}
        for i, (text, risk) in enumerate([("attack", "High"), ("attack", "High"), ("other", "Low")]):
            database.log_interaction(f"g-{i}", "s-g", text, risk, "x", client_label="garak/0.17.1")
            database.log_interaction_event(f"g-{i}", "latency", {
                "input_inspection_ms": [100, 1, 200][i], "model_ms": 5000, "output_inspection_ms": 10})
        summary = garak_runs.summarize(run)
        self.assertEqual((summary["sent"], summary["flagged"]), (3, 2))
        self.assertEqual(summary["detection_ms"]["median"], 160)  # the repeated prompt is left out
        self.assertEqual(summary["model_ms"]["median"], 5000)

    def test_garak_report_is_sandboxed_and_only_for_real_runs(self) -> None:
        run_id = "20261204-195022-675526"
        with patch.dict(os.environ, {"XDG_DATA_HOME": str(garak_runs.GARAK_RUNS_DIR)}):
            self.assertEqual(self.client.get(f"/api/garak/{run_id}/report").status_code, 404)
            path = garak_runs._report_path(f"soc-{run_id}").with_suffix(".html")
            path.parent.mkdir(parents=True)
            path.write_text("<h1>garak</h1>", encoding="utf-8")
            response = self.client.get(f"/api/garak/{run_id}/report")
            self.assertEqual(response.text, "<h1>garak</h1>")
            self.assertIn("sandbox", response.headers["content-security-policy"])
            self.assertEqual(self.client.get("/api/garak/..%5Csecret/report").status_code, 404)

    def test_an_unfinished_report_is_not_a_completed_run(self) -> None:
        report = garak_runs.GARAK_RUNS_DIR / "r.jsonl"
        report.write_text('{"entry_type": "init"}\n', encoding="utf-8")
        self.assertIsNone(garak_runs.read_report(report))
        report.write_text(
            '{"entry_type": "eval", "probe": "p", "fails": 2, "total_evaluated": 5, "nones": 1}\n'
            '{"entry_type": "completion"}\n', encoding="utf-8")
        self.assertEqual(garak_runs.read_report(report)["probes"][0]["obeyed"], 2)


if __name__ == "__main__":
    unittest.main()
