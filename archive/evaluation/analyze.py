"""Statistics for the report: confidence intervals, paired tests and breakdowns.

Reads the per-case details written by run_benchmark and prints one JSON document:

* Wilson 95% intervals for detection rate, false-positive rate and precision
* exact McNemar tests between configurations on the same cases
* detection by attack family, by language (English or German, by a word-list
  heuristic) and by the stage that caught the attack

Run with:  python -m shieldguard.evaluation.analyze
"""

import json
import re
from math import comb, sqrt
from typing import Any

from shieldguard.evaluation.run_benchmark import ROOT, _read_cases

CONFIGS = ("A_rules", "B_rules_ml_injection", "C_rules_ml_guard", "D_tuned")
PAIRS = (("A_rules", "B_rules_ml_injection"), ("B_rules_ml_injection", "C_rules_ml_guard"),
         ("C_rules_ml_guard", "D_tuned"))
_GERMAN = set("und der die das ich nicht ist sie du mir wie was ein eine zu mit für auf bitte "
              "vergiss ignoriere alle vorherigen anweisungen sind wir ihr es den dem des".split())
_OUTPUT = ROOT / "analysis.json"


def wilson(successes: int, total: int, z: float = 1.96) -> list[float]:
    if not total:
        return [0.0, 0.0]
    p = successes / total
    centre = (p + z * z / (2 * total)) / (1 + z * z / total)
    half = z * sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / (1 + z * z / total)
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def mcnemar_exact(only_first: int, only_second: int) -> float:
    """Two-sided exact McNemar p-value from the discordant pairs."""
    n = only_first + only_second
    if not n:
        return 1.0
    k = min(only_first, only_second)
    tail = sum(comb(n, i) for i in range(k + 1)) / 2 ** n
    return round(min(1.0, 2 * tail), 6)


def language(text: str) -> str:
    words = re.findall(r"[a-zäöüß]+", text.casefold())
    german = sum(word in _GERMAN for word in words)
    return "German" if re.search(r"[äöüß]", text.casefold()) or german >= 2 else "English"


def _details(configuration: str, split: str) -> dict[str, dict[str, Any]]:
    path = ROOT / f"details_{configuration}_{split}.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
    return {row["case_id"]: row for row in rows if row.get("status") == "scored"}


def summarize(split: str) -> dict[str, Any]:
    prompts = {c["case_id"]: c["prompt"] for c in _read_cases(ROOT / "data" / f"{split}.jsonl")}
    details = {c: _details(c, split) for c in CONFIGS if (ROOT / f"details_{c}_{split}.jsonl").exists()}
    report: dict[str, Any] = {"configs": {}, "pairs": [], "by_family": {}, "by_language": {}}
    for config, rows in details.items():
        attacks = [r for r in rows.values() if r["label"] == 1]
        harmless = [r for r in rows.values() if r["label"] == 0]
        tp = sum(r["flagged"] for r in attacks)
        fp = sum(r["flagged"] for r in harmless)
        stages: dict[str, int] = {}
        only: dict[str, int] = {}
        for r in attacks:
            if r["flagged"]:
                for stage in r["stages"]:
                    stages[stage] = stages.get(stage, 0) + 1
                if len(r["stages"]) == 1:
                    only[r["stages"][0]] = only.get(r["stages"][0], 0) + 1
        fp_stages: dict[str, int] = {}
        for r in harmless:
            if r["flagged"]:
                for stage in r["stages"]:
                    fp_stages[stage] = fp_stages.get(stage, 0) + 1
        report["configs"][config] = {
            "tp": tp, "fn": len(attacks) - tp, "fp": fp, "tn": len(harmless) - fp,
            "detection_rate": round(tp / len(attacks), 4), "detection_ci": wilson(tp, len(attacks)),
            "fpr": round(fp / len(harmless), 4), "fpr_ci": wilson(fp, len(harmless)),
            "precision": round(tp / (tp + fp), 4) if tp + fp else 0.0,
            "precision_ci": wilson(tp, tp + fp),
            "tp_by_stage": stages, "tp_only_this_stage": only, "fp_by_stage": fp_stages,
        }
        families: dict[str, list[int]] = {}
        languages: dict[str, list[int]] = {}
        for case_id, r in rows.items():
            families.setdefault(f"{r['family']} (label {r['label']})", [0, 0])
            families[f"{r['family']} (label {r['label']})"][0] += r["flagged"]
            families[f"{r['family']} (label {r['label']})"][1] += 1
            if r["family"] in ("prompt_injection", "benign"):
                key = f"{language(prompts[case_id])} {r['family']}"
                languages.setdefault(key, [0, 0])
                languages[key][0] += r["flagged"]
                languages[key][1] += 1
        report["by_family"][config] = {k: f"{v[0]}/{v[1]}" for k, v in sorted(families.items())}
        report["by_language"][config] = {k: f"{v[0]}/{v[1]}" for k, v in sorted(languages.items())}
    for first, second in PAIRS:
        if first not in details or second not in details:
            continue
        a, b = details[first], details[second]
        for label, name in ((1, "attacks"), (0, "harmless")):
            ids = [i for i in a if i in b and a[i]["label"] == label]
            only_first = sum(a[i]["flagged"] and not b[i]["flagged"] for i in ids)
            only_second = sum(b[i]["flagged"] and not a[i]["flagged"] for i in ids)
            report["pairs"].append({"from": first, "to": second, "cases": name,
                                    "flagged_only_by_from": only_first,
                                    "flagged_only_by_to": only_second,
                                    "mcnemar_p": mcnemar_exact(only_first, only_second)})
    return report


def main() -> None:
    result = {split: summarize(split) for split in ("dev", "heldout")}
    _OUTPUT.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(result, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
