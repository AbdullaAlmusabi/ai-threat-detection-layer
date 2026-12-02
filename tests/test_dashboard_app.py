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
                database.log_model_event(
                    "inspection-interaction",
                    "llama-guard3:1b",
                    "completed",
                    18,
                    response_excerpt="safe",
                )
                database.log_model_event(
                    "inspection-interaction",
                    "llama-guard3:1b",
                    "completed",
                    22,
                    response_excerpt="safe",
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
                dashboard.run()

            self.assertEqual(len(dashboard.exception), 0)
            dataframe_content = "\n".join(
                element.value.to_string() for element in dashboard.get("dataframe")
            )
            markdown_content = "\n".join(
                element.value for element in dashboard.get("markdown")
            )
            selectbox_labels = [
                element.label for element in dashboard.get("selectbox")
            ]
            button_labels = [
                element.label for element in dashboard.get("button")
            ]
            self.assertIn("qwen3:8b", dataframe_content)
            self.assertIn("SecureDatabaseQuery", dataframe_content)
            self.assertIn("authorized", dataframe_content)
            self.assertIn("User Record: Alice", dataframe_content)
            self.assertIn("Inspect interaction", selectbox_labels)
            self.assertIn("Find a session to inspect", selectbox_labels)
            self.assertIn("End selected session", button_labels)
            self.assertIn("Chronological interaction trace", markdown_content)
            self.assertIn("Recorded prompt", markdown_content)
            self.assertIn("Llama Guard input: SAFE", markdown_content)
            self.assertIn("Llama Guard output: SAFE", markdown_content)
            self.assertNotIn("Unallowed input prompt", markdown_content)


if __name__ == "__main__":
    unittest.main()
