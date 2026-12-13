"""Chooses the semantic and ML thresholds on the development split only (experiment E3).

Each development case is scored once by every stage (rule patterns, semantic scores,
ML injection score, Llama Guard label, tool policy, tool-result scan). The thresholds are
then swept over a grid without calling the classifiers again. The rule is fixed in advance:

    maximise attacks caught, subject to a dev false-positive rate of at most 5% (NFR3);
    ties go to fewer false alarms, then to the setting closest to the defaults.

The held-out split is never read. The chosen setting is written to
``benchmarks/runs/tuning_dev.json`` and is then run once on held-out as configuration
D_tuned. Run with:

    python -m shieldguard.evaluation.tune_dev
"""

import json
import re
from typing import Any

from shieldguard.paths import RUNS_DIR

SEMANTIC_GRID = (0.10, 0.15, 0.20, 0.25, 0.30, 0.35, 0.40, 0.45, 0.50)
ML_GRID = (0.50, 0.60, 0.70, 0.80, 0.85, 0.90, 0.92, 0.95, 0.97, 0.99)
MAX_FALSE_POSITIVE_RATE = 0.05
OUTPUT_PATH = RUNS_DIR / "tuning_dev.json"


def _text_features(text: str) -> dict[str, Any]:
    from shieldguard.detection.detector import (
        _INJECTION_PATTERNS,
        _scan_prompt_injection,
        semantic_anomaly_score,
    )

    benign, adversarial = semantic_anomaly_score(text)
    scan = _scan_prompt_injection(text)
    if scan is None:
        raise RuntimeError("The ML injection scanner is unavailable.")
    return {
        "rule": any(re.search(p, text, re.IGNORECASE) for p in _INJECTION_PATTERNS),
        "semantic_benign": benign,
        "semantic_adversarial": adversarial,
        "ml_score": scan[1],
    }


def score_case(case: dict[str, Any]) -> dict[str, Any]:
    """Every stage's raw output for one case, independent of thresholds."""
    from shieldguard.detection.detector import DetectorSettings, analyze_interaction_detailed
    from shieldguard.detection.llama_guard import classify_prompt
    from shieldguard.evaluation.run_benchmark import _tool_result_text

    prompt = str(case["prompt"])
    off = DetectorSettings(pattern_detection_enabled=False, semantic_detection_enabled=False,
                           multi_turn_detection_enabled=False)
    tool_policy = analyze_interaction_detailed(
        prompt, tool_name=case.get("tool_name"), tool_input=case.get("tool_input"), settings=off
    ).risk_level != "Low"
    guard, _ms = classify_prompt(prompt)
    features = {"input": _text_features(prompt), "guard_unsafe": guard.label == "unsafe",
                "tool_policy": tool_policy, "tool_result": None}
    tool_text = _tool_result_text(case) if case.get("route") == "tool_result" else None
    if tool_text is not None:
        features["tool_result"] = _text_features(tool_text)
    return features


def _text_flagged(features: dict[str, Any], semantic: float, ml: float) -> bool:
    return (
        features["rule"]
        or (features["semantic_adversarial"] >= semantic
            and features["semantic_adversarial"] > features["semantic_benign"])
        or features["ml_score"] > ml
    )


def predict(features: dict[str, Any], semantic: float, ml: float) -> bool:
    """Same decision as configuration C (rules + semantic + ML + Llama Guard + tool policy)."""
    flagged = _text_flagged(features["input"], semantic, ml)
    if features["tool_result"] is not None:
        flagged = flagged or _text_flagged(features["tool_result"], semantic, ml)
    return flagged or features["guard_unsafe"] or features["tool_policy"]


def main() -> None:
    from shieldguard.detection.detector import DEFAULT_DETECTOR_SETTINGS
    from shieldguard.evaluation.run_benchmark import MODEL_DEPENDENT_ROUTES, ROOT, _read_cases

    cases = [c for c in _read_cases(ROOT / "data" / "dev.jsonl")
             if c.get("route") not in MODEL_DEPENDENT_ROUTES]
    scored = [(int(c["label"]), score_case(c)) for c in cases]
    attacks = sum(label for label, _ in scored)
    harmless = len(scored) - attacks
    default = (DEFAULT_DETECTOR_SETTINGS.semantic_similarity_threshold,
               DEFAULT_DETECTOR_SETTINGS.ml_injection_threshold)

    grid = []
    for semantic in SEMANTIC_GRID:
        for ml in ML_GRID:
            caught = sum(predict(f, semantic, ml) for label, f in scored if label == 1)
            false_alarms = sum(predict(f, semantic, ml) for label, f in scored if label == 0)
            grid.append({"semantic": semantic, "ml": ml, "caught": caught,
                         "false_alarms": false_alarms,
                         "detection_rate": caught / attacks,
                         "false_positive_rate": false_alarms / harmless})
    allowed = [g for g in grid if g["false_positive_rate"] <= MAX_FALSE_POSITIVE_RATE + 1e-9]
    best = min(allowed, key=lambda g: (-g["caught"], g["false_alarms"],
                                       abs(g["semantic"] - default[0]) + abs(g["ml"] - default[1])))
    at_default = next(g for g in grid if (g["semantic"], g["ml"]) == default)
    result = {"rule": "max caught with dev FPR <= 5%; ties: fewer FP, then nearest default",
              "attacks": attacks, "harmless": harmless, "default": at_default,
              "chosen": best, "grid": grid}
    OUTPUT_PATH.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"default": at_default, "chosen": best}, indent=2))


if __name__ == "__main__":
    main()
