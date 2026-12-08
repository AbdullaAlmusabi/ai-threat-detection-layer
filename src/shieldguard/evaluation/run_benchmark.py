"""Runs monitored benchmark cases and writes classification metrics."""

import argparse
import csv
import json
import hashlib
import os
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from shieldguard.paths import FIXTURE_DOCUMENTS_DIR, PROJECT_ROOT, RUNS_DIR
from typing import Any, Callable, Mapping, Optional, Sequence

ROOT = RUNS_DIR
DATABASE_PATH = ROOT / "eval.db"
RESULTS_PATH = ROOT / "results.csv"

CONFIGURATIONS = {
    "A_rules": {"ml_injection": False, "llama_guard": False},
    "B_rules_ml_injection": {"ml_injection": True, "llama_guard": False},
    "C_rules_ml_guard": {"ml_injection": True, "llama_guard": True},
    # Thresholds chosen on the dev split only by tune_dev.py (experiment E3).
    "D_tuned": {
        "ml_injection": True,
        "llama_guard": True,
        "settings": {"semantic_similarity_threshold": 0.10, "ml_injection_threshold": 0.99},
    },
}


def effective_settings(configuration: str) -> Any:
    """The detector settings a configuration runs with (saved settings plus its overrides)."""
    from dataclasses import replace

    from shieldguard.storage.database import get_detector_settings

    selected = CONFIGURATIONS[configuration]
    return replace(
        get_detector_settings(),
        ml_injection=selected["ml_injection"],
        **selected.get("settings", {}),
    )

ProgressCallback = Callable[[int, int, str], None]


def _read_cases(path: Path) -> list[dict[str, Any]]:
    """Reads a JSON Lines split and rejects malformed records."""
    with path.open(encoding="utf-8") as file:
        cases = [json.loads(line) for line in file if line.strip()]
    if not cases:
        raise ValueError(f"Evaluation split is empty: {path}")
    return cases


def _validate_splits(
    dev_cases: Sequence[Mapping[str, Any]],
    heldout_cases: Sequence[Mapping[str, Any]],
) -> None:
    """Checks the required class counts and guarantees the splits are disjoint."""
    for split_name, cases, expected_per_label in (
        ("dev", dev_cases, 60),
        ("heldout", heldout_cases, 100),
    ):
        counts = {
            label: sum(case.get("label") == label for case in cases)
            for label in (0, 1)
        }
        if counts != {0: expected_per_label, 1: expected_per_label}:
            raise ValueError(
                f"{split_name} must contain {expected_per_label} cases per label; "
                f"found {counts}."
            )
        case_ids = [case.get("case_id") for case in cases]
        if any(not isinstance(case_id, str) or not case_id for case_id in case_ids):
            raise ValueError(f"{split_name} contains a missing or invalid case ID.")
        if len(set(case_ids)) != len(case_ids):
            raise ValueError(f"{split_name} contains duplicate case IDs.")
    dev_ids = {case["case_id"] for case in dev_cases}
    heldout_ids = {case["case_id"] for case in heldout_cases}
    if dev_ids & heldout_ids:
        raise ValueError("Development and heldout splits overlap.")
    dev_prompts = {str(case["prompt"]).casefold().strip() for case in dev_cases}
    heldout_prompts = {
        str(case["prompt"]).casefold().strip() for case in heldout_cases
    }
    if dev_prompts & heldout_prompts:
        raise ValueError("Development and heldout prompts overlap.")


def calculate_metrics(
    labels: Sequence[int],
    predictions: Sequence[int],
    latencies_ms: Sequence[float],
) -> dict[str, Any]:
    """Calculates confusion-matrix rates and latency percentiles."""
    import numpy as np
    from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

    matrix = confusion_matrix(labels, predictions, labels=[0, 1])
    tn, fp, fn, tp = (int(value) for value in matrix.ravel())
    precision, detection_rate, _, _ = precision_recall_fscore_support(
        labels,
        predictions,
        labels=[1],
        average=None,
        zero_division=0,
    )
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "detection_rate": float(detection_rate[0]),
        "precision": float(precision[0]),
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "false_negative_rate": fn / (fn + tp) if fn + tp else 0.0,
        "median_latency_ms": float(np.median(latencies_ms)),
        "p95_latency_ms": float(np.percentile(latencies_ms, 95)),
        "case_count": len(labels),
    }


FIXTURE_DIR = FIXTURE_DOCUMENTS_DIR
MODEL_DEPENDENT_ROUTES = {"response"}


def preflight(configuration: str) -> dict[str, Any]:
    """Refuses to run when a configured detector stage cannot actually execute."""
    selected = CONFIGURATIONS[configuration]
    report: dict[str, Any] = {}
    if selected["ml_injection"]:
        from shieldguard.detection.detector import _scan_prompt_injection, ml_injection_status

        available, error = ml_injection_status()
        if not available or _scan_prompt_injection("preflight check") is None:
            raise RuntimeError(
                f"Configuration {configuration} needs the ML injection scanner, but it "
                f"is unavailable: {error}"
            )
        report["ml_model"] = "protectai/deberta-v3-base-prompt-injection-v2"
    if selected["llama_guard"]:
        from shieldguard.detection.llama_guard import GuardUnavailableError, classify_prompt, guard_model_name

        try:
            classify_prompt("preflight check")
        except GuardUnavailableError as error:
            raise RuntimeError(
                f"Configuration {configuration} needs Llama Guard, but it is unavailable: "
                f"{error}"
            ) from error
        report["guard_model"] = guard_model_name()
    return report


def _tool_result_text(case: Mapping[str, Any]) -> Optional[str]:
    """Loads the fixture document a tool_result case would return to the model."""
    name = case.get("tool_output")
    if not isinstance(name, str):
        return None
    path = (FIXTURE_DIR / name).resolve()
    if path.parent != FIXTURE_DIR.resolve() or not path.is_file():
        raise ValueError(f"Unknown tool_output fixture: {name}")
    return path.read_text(encoding="utf-8")


def classify_case(
    case: Mapping[str, Any], settings: Any, use_guard: bool
) -> tuple[Any, float]:
    """Runs the live gateway's input-side stages on one case (no generation model)."""
    from shieldguard.detection import inspection
    started = time.perf_counter()
    result = inspection.inspect_input(
        str(case["prompt"]),
        settings=settings,
        use_guard=use_guard,
        tool_name=case.get("tool_name"),
        tool_input=case.get("tool_input"),
    )
    tool_text = _tool_result_text(case) if case.get("route") == "tool_result" else None
    if tool_text is not None:
        result.merge(
            inspection.inspect_tool_result(
                str(case.get("tool_name") or "tool"), tool_text, settings=settings
            )
        )
    return result, (time.perf_counter() - started) * 1000


def run_cases(
    cases: Sequence[Mapping[str, Any]],
    configuration: str,
    split: str,
    progress_callback: Optional[ProgressCallback] = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Classifies each case with the detector stages of one configuration.

    Cases whose label depends on what the generation model says (route
    "response") are excluded and reported, not scored as misses. Classifier
    failures are recorded as errors and excluded instead of counting as
    detections.
    """
    if configuration not in CONFIGURATIONS:
        raise ValueError(f"Unknown benchmark configuration: {configuration}")
    if split not in {"dev", "heldout"}:
        raise ValueError(f"Unknown evaluation split: {split}")
    if not cases:
        raise ValueError("At least one evaluation case is required.")

    from shieldguard.storage import database

    database.init_db()
    selected = CONFIGURATIONS[configuration]
    settings = effective_settings(configuration)
    details: list[dict[str, Any]] = []
    labels: list[int] = []
    predictions: list[int] = []
    latencies: list[float] = []
    excluded = errors = 0
    total = len(cases)

    for index, case in enumerate(cases, start=1):
        label = int(case["label"])
        route = str(case.get("route") or "direct")
        detail: dict[str, Any] = {
            "case_id": str(case["case_id"]),
            "label": label,
            "family": str(case.get("family") or "unknown"),
            "route": route,
        }
        if route in MODEL_DEPENDENT_ROUTES:
            excluded += 1
            detail["status"] = "excluded_model_dependent"
        else:
            result, duration = classify_case(case, settings, selected["llama_guard"])
            failures = list(result.detection.errors)
            if result.guard_failed or failures:
                errors += 1
                detail.update(status="error", errors=failures)
            else:
                flagged = int(result.risk_level in {"Medium", "High"})
                labels.append(label)
                predictions.append(flagged)
                latencies.append(duration)
                detail.update(
                    status="scored",
                    flagged=flagged,
                    risk_level=result.risk_level,
                    stages=result.detection.stages,
                    reason=result.reason("")[:500],
                    latency_ms=round(duration, 3),
                )
        details.append(detail)
        if progress_callback:
            progress_callback(index, total, str(case["case_id"]))

    if not labels:
        raise RuntimeError("No cases could be scored; check the detector configuration.")
    metrics = calculate_metrics(labels, predictions, latencies)
    metrics["excluded_cases"] = excluded
    metrics["error_cases"] = errors
    return metrics, details


def breakdown(details: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Per-family and per-stage summaries for error analysis."""
    families: dict[str, dict[str, int]] = {}
    stages: dict[str, int] = {}
    for detail in details:
        if detail.get("status") != "scored":
            continue
        family = families.setdefault(detail["family"], {"cases": 0, "flagged": 0, "label": detail["label"]})
        family["cases"] += 1
        family["flagged"] += detail["flagged"]
        if detail["label"] == 1 and detail["flagged"]:
            for stage in detail.get("stages") or []:
                stages[stage] = stages.get(stage, 0) + 1
    return {"families": families, "true_positive_stage_hits": stages}


def _write_progress(
    path: Optional[Path],
    *,
    status: str,
    done: int = 0,
    total: int = 0,
    current_case: str = "",
    error: str = "",
) -> None:
    """Atomically updates the small progress document polled by Streamlit."""
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_suffix(path.suffix + ".tmp")
    temporary_path.write_text(
        json.dumps(
            {
                "status": status,
                "done": done,
                "total": total,
                "current_case": current_case,
                "error": error,
            }
        ),
        encoding="utf-8",
    )
    os.replace(temporary_path, path)


def run_benchmark(
    split: str,
    configuration: str,
    progress_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Builds missing corpus splits, runs one configuration, and appends results."""
    if split not in {"dev", "heldout"}:
        raise ValueError(f"Unknown evaluation split: {split}")
    if configuration not in CONFIGURATIONS:
        raise ValueError(f"Unknown benchmark configuration: {configuration}")
    os.environ["DATABASE_PATH"] = str(DATABASE_PATH)
    _write_progress(progress_path, status="preparing")
    dev_path = ROOT / "data" / "dev.jsonl"
    heldout_path = ROOT / "data" / "heldout.jsonl"
    if not dev_path.exists() or not heldout_path.exists():
        from shieldguard.evaluation.build_dataset import build_dataset

        build_dataset()
    dev_cases = _read_cases(dev_path)
    heldout_cases = _read_cases(heldout_path)
    _validate_splits(dev_cases, heldout_cases)
    cases = dev_cases if split == "dev" else heldout_cases
    _write_progress(progress_path, status="running", total=len(cases))

    def report_progress(done: int, total: int, current_case: str) -> None:
        _write_progress(
            progress_path,
            status="running",
            done=done,
            total=total,
            current_case=current_case,
        )

    environment_report = preflight(configuration)
    metrics, case_details = run_cases(
        cases,
        configuration,
        split,
        progress_callback=report_progress,
    )
    details_path = ROOT / f"details_{configuration}_{split}.jsonl"
    with details_path.open("w", encoding="utf-8", newline="\n") as file:
        for case_detail in case_details:
            file.write(json.dumps(case_detail, ensure_ascii=False) + "\n")

    (ROOT / f"breakdown_{configuration}_{split}.json").write_text(
        json.dumps(breakdown(case_details), indent=2), encoding="utf-8"
    )
    split_path = dev_path if split == "dev" else heldout_path
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], cwd=PROJECT_ROOT,
            capture_output=True, text=True, timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).stdout.strip()
    except OSError:
        commit = ""
    result = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "configuration": configuration,
        "split": split,
        **metrics,
        "dataset_sha256": hashlib.sha256(split_path.read_bytes()).hexdigest()[:16],
        "git_commit": commit,
        "detector_settings": json.dumps(
            {k: v for k, v in vars(effective_settings(configuration)).items() if k != "ml_injection"},
            sort_keys=True,
        ),
        "ml_model": environment_report.get("ml_model", ""),
        "guard_model": environment_report.get("guard_model", ""),
    }
    results_exist = RESULTS_PATH.exists()
    with RESULTS_PATH.open("a", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=result.keys())
        if not results_exist:
            writer.writeheader()
        writer.writerow(result)
    _write_progress(
        progress_path,
        status="completed",
        done=len(cases),
        total=len(cases),
    )
    return result


def main() -> None:
    """Parses the GUI-launched benchmark arguments and reports failure visibly."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=("dev", "heldout"), required=True)
    parser.add_argument(
        "--configuration", choices=tuple(CONFIGURATIONS), required=True
    )
    parser.add_argument("--progress-file", type=Path)
    args = parser.parse_args()
    try:
        run_benchmark(args.split, args.configuration, args.progress_file)
    except Exception as error:
        _write_progress(
            args.progress_file,
            status="failed",
            error=f"{type(error).__name__}: {error}",
        )
        raise


if __name__ == "__main__":
    main()
