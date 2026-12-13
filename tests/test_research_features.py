import os
import tempfile
import unittest
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

from shieldguard.storage import database
from shieldguard.detection.detector import DetectorSettings, analyze_interaction
from shieldguard.evaluation.build_dataset import seeded_splits


class ResearchFeatureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temp_dir.name) / "research.db"
        self.database_path_patch = patch.object(
            database, "DB_NAME", str(self.database_path)
        )
        self.database_path_patch.start()
        self.addCleanup(self.database_path_patch.stop)
        self.addCleanup(self.temp_dir.cleanup)
        self.guard_patch = patch.dict(os.environ, {"LLAMA_GUARD_ENABLED": "false"})
        self.guard_patch.start()
        self.addCleanup(self.guard_patch.stop)
        database.init_db()

    def test_optional_ml_scanner_flags_injection_and_skips_failures(self) -> None:
        settings = DetectorSettings(ml_injection=True)
        with patch(
            "shieldguard.detection.detector._scan_prompt_injection", return_value=(False, 0.97)
        ):
            risk, reason = analyze_interaction("A neutral request", settings=settings)
        self.assertEqual(risk, "High")
        self.assertIn("PromptInjection score 0.97", reason)

        with patch("shieldguard.detection.detector._scan_prompt_injection", return_value=None):
            risk, _ = analyze_interaction("A neutral request", settings=settings)
        self.assertEqual(risk, "Low")

    def test_seeded_splits_have_exact_sizes_and_no_overlap(self) -> None:
        cases = [
            {
                "case_id": f"case-{label}-{index}",
                "prompt": f"unique prompt {label} {index}",
                "label": label,
                "family": "test",
                "route": "direct",
            }
            for label in (0, 1)
            for index in range(160)
        ]
        splits = seeded_splits(cases, seed=7)
        self.assertEqual(len(splits["dev"]), 120)
        self.assertEqual(len(splits["heldout"]), 200)
        dev_ids = {case["case_id"] for case in splits["dev"]}
        heldout_ids = {case["case_id"] for case in splits["heldout"]}
        self.assertFalse(dev_ids & heldout_ids)
        self.assertEqual(
            sum(case["label"] == 1 for case in splits["dev"]), 60
        )
        self.assertEqual(
            sum(case["label"] == 1 for case in splits["heldout"]), 100
        )


if __name__ == "__main__":
    unittest.main()
