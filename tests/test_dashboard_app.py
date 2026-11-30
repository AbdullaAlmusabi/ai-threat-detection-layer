import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import database
from streamlit.testing.v1 import AppTest


class DashboardEventDisplayTests(unittest.TestCase):
    def test_interaction_inspection_displays_provider_and_tool_events(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            database_path = Path(temp_dir) / "security_logs.db"
            with patch.object(database, "DB_NAME", str(database_path)):
                database.init_db()
                database.log_interaction(
                    "inspection-interaction",
                    "inspection-session",
                    "Look up user_1",
                    "Low",
                    "No high-risk pattern detected",
                    tool_name="SecureDatabaseQuery",
                    tool_arguments={"user_id": "user_1"},
                    policy_action="allow",
                    outcome="completed",
                    model_name="qwen3:8b",
                )
                database.log_model_event(
                    "inspection-interaction",
                    "qwen3:8b",
                    "completed",
                    1250,
                    response_excerpt="I will look up the record.",
                )
                database.log_tool_event(
                    "inspection-interaction",
                    "inspection-session",
                    "SecureDatabaseQuery",
                    {"user_id": "user_1"},
                    "authorized",
                    "completed",
                    12,
                    result_excerpt="User Record: Alice",
                )
                database.complete_interaction(
                    "inspection-interaction",
                    "completed",
                    1262,
                    response_excerpt="User Record: Alice",
                )

                dashboard = AppTest.from_file(
                    str(Path(__file__).resolve().parents[1] / "app.py"),
                    default_timeout=10,
                )
                dashboard.session_state["detailed_view"] = True
                dashboard.run()

            self.assertEqual(len(dashboard.exception), 0)
            dataframe_content = "\n".join(
                element.value.to_string() for element in dashboard.get("dataframe")
            )
            self.assertIn("qwen3:8b", dataframe_content)
            self.assertIn("SecureDatabaseQuery", dataframe_content)
            self.assertIn("authorized", dataframe_content)
            self.assertIn("User Record: Alice", dataframe_content)


if __name__ == "__main__":
    unittest.main()
