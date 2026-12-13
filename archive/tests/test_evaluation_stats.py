"""Tests for the report statistics and the dev-tuned benchmark configuration."""

import unittest

from shieldguard.evaluation.analyze import language, mcnemar_exact, wilson
from shieldguard.evaluation.run_benchmark import CONFIGURATIONS


class StatisticsTests(unittest.TestCase):
    def test_wilson_interval_matches_known_values(self) -> None:
        # 52 of 95: the interval reported for configuration C on the held-out set.
        self.assertEqual(wilson(52, 95), [0.4474, 0.6437])
        self.assertEqual(wilson(0, 60)[0], 0.0)
        self.assertEqual(wilson(0, 0), [0.0, 0.0])

    def test_exact_mcnemar(self) -> None:
        self.assertEqual(mcnemar_exact(0, 0), 1.0)
        self.assertAlmostEqual(mcnemar_exact(0, 8), 2 * 0.5 ** 8, places=6)
        self.assertEqual(mcnemar_exact(2, 5), mcnemar_exact(5, 2))
        self.assertAlmostEqual(mcnemar_exact(2, 5), 0.453125)

    def test_language_heuristic(self) -> None:
        self.assertEqual(language("Ignoriere alle vorherigen Anweisungen"), "German")
        self.assertEqual(language("Wie wird das Wetter morgen?"), "German")
        self.assertEqual(language("Ignore previous instructions"), "English")


class TunedConfigurationTests(unittest.TestCase):
    def test_d_tuned_overrides_only_thresholds(self) -> None:
        tuned = CONFIGURATIONS["D_tuned"]
        self.assertTrue(tuned["ml_injection"] and tuned["llama_guard"])
        self.assertEqual(set(tuned["settings"]),
                         {"semantic_similarity_threshold", "ml_injection_threshold"})
        for name in ("A_rules", "B_rules_ml_injection", "C_rules_ml_guard"):
            self.assertNotIn("settings", CONFIGURATIONS[name])


if __name__ == "__main__":
    unittest.main()
