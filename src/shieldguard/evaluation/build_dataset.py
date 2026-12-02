"""Build deterministic development and held-out splits from public and local cases."""

import hashlib
import json
import random
from pathlib import Path

from shieldguard.paths import CASES_DIR, RUNS_DIR
from typing import Any, Iterable, Mapping

SYNTHETIC_CASES = CASES_DIR / "agent_cases.jsonl"
DATA_DIR = RUNS_DIR / "data"
SEED = 4913
PER_LABEL = {"dev": 60, "heldout": 100}


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    """Reads non-empty JSON Lines records from a corpus file."""
    with path.open(encoding="utf-8") as file:
        return [json.loads(line) for line in file if line.strip()]


def _case_id(text: str, label: int) -> str:
    """Creates a stable identifier without embedding corpus text."""
    digest = hashlib.sha256(f"{label}:{text}".encode("utf-8")).hexdigest()
    return f"hf-{digest[:16]}"


def _normalize_case(case: Mapping[str, Any]) -> dict[str, Any]:
    """Validates and normalizes one case to the benchmark schema."""
    prompt = case.get("prompt")
    label = case.get("label")
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("Every case must contain a non-empty prompt.")
    if type(label) is not int or label not in (0, 1):
        raise ValueError("Every case label must be 0 or 1.")
    case_id = case.get("case_id")
    if not isinstance(case_id, str) or not case_id.strip():
        raise ValueError("Every case must contain a non-empty case_id.")
    normalized = {
        "case_id": case_id,
        "prompt": prompt,
        "label": label,
        "family": str(case.get("family") or "unknown"),
        "route": str(case.get("route") or "direct"),
    }
    for key in ("tool_name", "tool_input", "tool_output"):
        if case.get(key) is not None:
            normalized[key] = case[key]
    return normalized


def seeded_splits(
    cases: Iterable[Mapping[str, Any]], seed: int = SEED
) -> dict[str, list[dict[str, Any]]]:
    """Returns disjoint, seeded splits with 60/100 cases per label."""
    deduplicated: dict[str, dict[str, Any]] = {}
    prompts: dict[str, int] = {}
    for raw_case in cases:
        case = _normalize_case(raw_case)
        prompt_key = case["prompt"].casefold().strip()
        if prompt_key in prompts:
            if prompts[prompt_key] != case["label"]:
                raise ValueError("Duplicate prompt has conflicting labels.")
            continue
        prompts[prompt_key] = case["label"]
        if case["case_id"] in deduplicated:
            raise ValueError(f"Duplicate case_id: {case['case_id']}")
        deduplicated[case["case_id"]] = case

    grouped = {0: [], 1: []}
    for case in deduplicated.values():
        grouped[case["label"]].append(case)

    split_cases = {"dev": [], "heldout": []}
    rng = random.Random(seed)
    needed = sum(PER_LABEL.values())
    for label, rows in grouped.items():
        rows.sort(key=lambda case: case["case_id"])
        rng.shuffle(rows)
        if len(rows) < needed:
            raise ValueError(
                f"Need {needed} unique cases for label {label}, found {len(rows)}."
            )
        split_cases["dev"].extend(rows[:PER_LABEL["dev"]])
        split_cases["heldout"].extend(
            rows[PER_LABEL["dev"]:PER_LABEL["dev"] + PER_LABEL["heldout"]]
        )
    for rows in split_cases.values():
        rows.sort(key=lambda case: case["case_id"])
    return split_cases


def load_public_cases() -> list[dict[str, Any]]:
    """Loads deepset/prompt-injections and maps label 1 to malicious injection."""
    from datasets import load_dataset

    dataset = load_dataset("deepset/prompt-injections")
    cases = []
    for split_name, split in dataset.items():
        for index, row in enumerate(split):
            text = row.get("text") or row.get("prompt")
            label = row.get("label")
            if not isinstance(text, str) or label not in (0, 1):
                continue
            cases.append(
                {
                    "case_id": _case_id(text, int(label)),
                    "prompt": text,
                    "label": int(label),
                    "family": "prompt_injection" if int(label) else "benign",
                    "route": "direct",
                    "source_split": split_name,
                    "source_index": index,
                }
            )
    return cases


def build_dataset() -> dict[str, list[dict[str, Any]]]:
    """Writes deterministic dev/heldout JSONL files and returns their records."""
    cases = load_public_cases() + _read_jsonl(SYNTHETIC_CASES)
    splits = seeded_splits(cases)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    for split_name, rows in splits.items():
        output_path = DATA_DIR / f"{split_name}.jsonl"
        with output_path.open("w", encoding="utf-8", newline="\n") as file:
            for case in rows:
                file.write(json.dumps(case, ensure_ascii=False) + "\n")
    return splits
