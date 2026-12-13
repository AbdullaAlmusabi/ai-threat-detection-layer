import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient

from shieldguard.gateway import app as api
from shieldguard.storage import database
class GuardedApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temp_dir.name) / "security_logs.db"
        self.database_path_patch = patch.object(
            database, "DB_NAME", str(self.database_path)
        )
        self.database_path_patch.start()
        self.addCleanup(self.database_path_patch.stop)
        self.addCleanup(self.temp_dir.cleanup)
        self.api_token_patch = patch.dict(os.environ, {"API_AUTH_TOKEN": "test-token"})
        self.api_token_patch.start()
        self.addCleanup(self.api_token_patch.stop)
        self.guard_enabled_patch = patch.dict(
            os.environ,
            {
                "LLAMA_GUARD_ENABLED": "false",
                "OLLAMA_MODEL": "qwen3:8b",
                "OLLAMA_BASE_URL": "http://localhost:11434",
                "AUTH_MODE": "local",
            },
        )
        self.guard_enabled_patch.start()
        self.addCleanup(self.guard_enabled_patch.stop)
        database.init_db()
        api.app.dependency_overrides[api.require_gateway_admin] = lambda: {
            "display_name": "Local development administrator", "is_admin": True}
        self.addCleanup(api.app.dependency_overrides.clear)
        self.client_context = TestClient(api.app, base_url="http://127.0.0.1:11434")
        self.client = self.client_context.__enter__()
        self.addCleanup(self.client_context.__exit__, None, None, None)

    def test_authentication_and_health_endpoints(self) -> None:
        self.assertEqual(self.client.get("/health/live").json(), {"status": "alive"})
        self.assertEqual(
            self.client.get("/health/ready").json(), {"status": "ready"}
        )

    def test_admin_can_tune_and_review_detector_settings(self) -> None:
        defaults_response = self.client.get("/admin/detection-settings")
        self.assertEqual(defaults_response.status_code, 200)
        defaults = defaults_response.json()
        self.assertEqual(defaults["semantic_similarity_threshold"], 0.35)
        self.assertFalse(defaults["ml_injection"])

        updated = {
            **defaults,
            "semantic_similarity_threshold": 0.6,
            "multi_turn_lookback": 3,
            "ml_injection": True,
        }
        response = self.client.put("/admin/detection-settings", json=updated)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), updated)
        self.assertEqual(
            database.get_detector_settings().semantic_similarity_threshold,
            0.6,
        )
        self.assertTrue(database.get_detector_settings().ml_injection)

        history = self.client.get("/admin/detection-settings/history")
        self.assertEqual(history.status_code, 200)
        self.assertEqual(len(history.json()), 1)
        self.assertEqual(
            history.json()[0]["changed_by"],
            "Local development administrator",
        )
        self.assertEqual(
            json.loads(history.json()[0]["new_settings"]),
            updated,
        )

        invalid = {**updated, "semantic_similarity_threshold": 1.1}
        self.assertEqual(
            self.client.put("/admin/detection-settings", json=invalid).status_code,
            422,
        )
        invalid_output_risk = {**updated, "pii_output_risk_level": "Low"}
        self.assertEqual(
            self.client.put(
                "/admin/detection-settings",
                json=invalid_output_risk,
            ).status_code,
            422,
        )

    def test_gateway_admin_routes_are_refused_in_local_mode(self) -> None:
        api.app.dependency_overrides.clear()
        for method, path in (("GET", "/admin/detection-settings"), ("PUT", "/admin/detection-settings"),
                             ("GET", "/admin/detection-settings/history")):
            self.assertEqual(self.client.request(method, path, json={}).status_code, 403)

    def test_detector_settings_api_requires_admin_in_oidc_mode(self) -> None:
        api.app.dependency_overrides.clear()
        with patch("shieldguard.gateway.auth.auth_mode", return_value="oidc"):
            response = self.client.get("/admin/detection-settings")
        self.assertEqual(response.status_code, 401)

    def test_ollama_root_health_probe_supports_get_and_head(self) -> None:
        get_response = self.client.get("/")
        head_response = self.client.head("/")
        self.assertEqual(get_response.status_code, 200)
        self.assertEqual(get_response.text, "Ollama is running")
        self.assertEqual(head_response.status_code, 200)

    def test_oidc_callback_stores_identity_and_returns_to_soc(self) -> None:
        oidc_client = MagicMock()
        oidc_client.authorize_access_token = AsyncMock(
            return_value={
                "userinfo": {
                    "tid": "tenant-id",
                    "oid": "object-id",
                    "sub": "subject-id",
                    "name": "SOC Admin",
                    "preferred_username": "admin@example.test",
                    "roles": ["SOC.Admin"],
                }
            }
        )
        with patch.dict(
            os.environ, {"SOC_PUBLIC_URL": "https://soc.example.test"}
        ), patch("shieldguard.gateway.auth.auth_mode", return_value="oidc"), patch(
            "shieldguard.gateway.auth.oauth.create_client", return_value=oidc_client
        ):
            callback = self.client.get("/auth/callback", follow_redirects=False)
            session = self.client.get("https://127.0.0.1:11434/auth/session")

        self.assertEqual(callback.status_code, 307)
        self.assertEqual(callback.headers["location"], "https://soc.example.test")
        self.assertEqual(
            session.json(),
            {
                "user_id": "tenant-id:object-id",
                "display_name": "SOC Admin",
                "email": "admin@example.test",
                "tenant_id": "tenant-id",
                "is_admin": True,
            },
        )
        oidc_client.authorize_access_token.assert_awaited_once()

    def test_oidc_session_endpoint_requires_a_signed_in_user(self) -> None:
        with patch("shieldguard.gateway.auth.auth_mode", return_value="oidc"):
            response = self.client.get("/auth/session")
        self.assertEqual(response.status_code, 401)

if __name__ == "__main__":
    unittest.main()
