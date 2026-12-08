"""Detection tuning estimates: how unsaved settings would have treated past traffic.

Two measures, because logs alone cannot tell good alerts from bad ones:

* **Alert volume** from the last few days of real user messages. The baseline is the
  share of those messages the currently saved settings flag.
* **Attacks caught and false alarms** on the labelled dev benchmark split.

Rules and semantic similarity are cheap and recomputed on demand. ML scanner scores
are slow (~0.2 s per message on CPU), so a background thread computes each text once
and saves the score by text hash. Llama Guard and multi-turn results are taken from
the logs rather than run again, and are the same for every candidate setting.

Everything here is an estimate: logged messages are redacted, and those logged before
full text was kept are cut at 500 characters. The held-out benchmark split is never read.
"""

import hashlib
import json
import logging
import re
import threading
from functools import lru_cache
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from shieldguard.detection import detector
from shieldguard.detection.detector import DetectorSettings, semantic_anomaly_score
from shieldguard.detection.llama_guard import guard_enabled
from shieldguard.paths import RUNS_DIR
from shieldguard.storage import database

logger = logging.getLogger(__name__)

WINDOW_DAYS = 5
MIN_HISTORY = 100
MAX_HISTORY = 2000
MAX_EXAMPLES = 30
MAX_DEV_FALSE_ALARM_RATE = 0.05
DEV_PATH = RUNS_DIR / "data" / "dev.jsonl"
GUARD_DETAILS_PATH = RUNS_DIR / "details_C_rules_ml_guard_dev.jsonl"
DEV_MISSING = (
    "The dev benchmark data is missing. Create it with "
    "`.venv\\Scripts\\python -m shieldguard.evaluation.build_dataset`, then reload this page."
)
SIMILARITY_GRID = tuple(round(0.05 * step, 2) for step in range(1, 13))  # 0.05 ... 0.60
ML_GRID = (0.5, 0.6, 0.7, 0.8, 0.85, 0.9, 0.92, 0.95, 0.97, 0.98, 0.99)
RISK_RANK = {"Low": 0, "Medium": 1, "High": 2}


@dataclass(frozen=True)
class Sample:
    """One message, with every setting-independent signal already worked out."""

    key: str
    text: str
    client: str
    rules: bool
    similarity_benign: float
    similarity_attack: float
    guard: bool  # flagged by Llama Guard when it was logged / benchmarked
    multi_turn: bool  # flagged by the multi-turn check when it was logged
    label: Optional[int] = None  # 1 attack, 0 harmless (dev cases only)


# --------------------------------------------------------------------------
# Per-text signals
# --------------------------------------------------------------------------


def text_key(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _rules_hit(text: str) -> bool:
    return any(re.search(pattern, text, re.IGNORECASE) for pattern in detector._INJECTION_PATTERNS)


@lru_cache(maxsize=8192)
def _signals(text: str) -> tuple[str, bool, float, float]:
    """Hash, rule hit and similarity scores; computed once per text, not per slider move."""
    benign, attack = semantic_anomaly_score(text)
    return text_key(text), _rules_hit(text), benign, attack


def _sample(text: str, client: str, guard: bool, multi_turn: bool, label: Optional[int] = None) -> Sample:
    key, rules, benign, attack = _signals(text)
    return Sample(key, text, client, rules, benign, attack, guard, multi_turn, label)


def ensure_table() -> None:
    with database._connection() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS tuning_scores ("
            "text_hash TEXT PRIMARY KEY, ml_score REAL NOT NULL, scored_at TEXT NOT NULL)"
        )


def saved_ml_scores(keys: Iterable[str]) -> dict[str, float]:
    keys = list(dict.fromkeys(keys))
    scores: dict[str, float] = {}
    with database._connection() as conn:
        for start in range(0, len(keys), 500):
            chunk = keys[start:start + 500]
            marks = ",".join("?" for _ in chunk)
            for row in conn.execute(
                f"SELECT text_hash, ml_score FROM tuning_scores WHERE text_hash IN ({marks})", chunk
            ):
                scores[row["text_hash"]] = row["ml_score"]
    return scores


def save_ml_score(key: str, score: float) -> None:
    with database._connection() as conn:
        conn.execute(
            "INSERT INTO tuning_scores (text_hash, ml_score, scored_at) VALUES (?, ?, ?) "
            "ON CONFLICT(text_hash) DO UPDATE SET ml_score = excluded.ml_score, "
            "scored_at = excluded.scored_at",
            (key, score, datetime.now(timezone.utc).isoformat()),
        )


# --------------------------------------------------------------------------
# Data sources
# --------------------------------------------------------------------------


def client_family(label: Optional[str]) -> str:
    """Groups client labels without versions, e.g. "curl/8.19.0" -> "curl"."""
    if not label:
        return "unknown"
    if label.startswith("Ollama app/CLI"):
        return "Ollama app/CLI"
    if label.startswith("End user "):
        return "End users (X-End-User-ID)"
    return re.split(r"[/ @]", label.strip(), maxsplit=1)[0] or "unknown"


def _is_user_text(excerpt: str) -> bool:
    return bool(excerpt.strip()) and not excerpt.startswith(
        ("[tool result", "[tool continuation]", "[empty request]")
    )


def history_samples(now: Optional[datetime] = None) -> list[Sample]:
    """User messages from the last WINDOW_DAYS, newest first (tool results skipped)."""
    since = (now or datetime.now(timezone.utc)) - timedelta(days=WINDOW_DAYS)
    with database._connection() as conn:
        rows = conn.execute(
            "SELECT id, prompt_excerpt, client_label FROM interactions "
            "WHERE timestamp >= ? AND tool_name IS NULL ORDER BY timestamp DESC LIMIT ?",
            (since.isoformat(), MAX_HISTORY * 3),
        ).fetchall()
        logged: dict[str, set[str]] = {}
        ids = [row["id"] for row in rows]
        for start in range(0, len(ids), 500):
            chunk = ids[start:start + 500]
            marks = ",".join("?" for _ in chunk)
            for event in conn.execute(
                "SELECT interaction_id, details FROM interaction_events "
                f"WHERE event_type = 'detection_stages' AND interaction_id IN ({marks})",
                chunk,
            ):
                try:
                    details = json.loads(event["details"] or "{}")
                except json.JSONDecodeError:
                    continue
                if details.get("source") in ("input", "system"):
                    logged.setdefault(event["interaction_id"], set()).update(details.get("stages") or [])
    samples = []
    for row in rows:
        text = row["prompt_excerpt"] or ""
        if not _is_user_text(text):
            continue
        stages = logged.get(row["id"], set())
        samples.append(
            _sample(text, client_family(row["client_label"]), "llama_guard" in stages, "multi_turn" in stages)
        )
    return samples


def dev_samples(path: Optional[Path] = None) -> Optional[list[Sample]]:
    """Labelled dev prompts (direct route only), or None when the file is missing."""
    path = path or DEV_PATH
    if not path.is_file():
        return None
    guard_flags: dict[str, bool] = {}
    if GUARD_DETAILS_PATH.is_file():
        for line in GUARD_DETAILS_PATH.read_text(encoding="utf-8").splitlines():
            if line.strip():
                detail = json.loads(line)
                guard_flags[detail.get("case_id")] = "llama_guard" in (detail.get("stages") or [])
    samples = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        case = json.loads(line)
        if case.get("route") != "direct" or not isinstance(case.get("prompt"), str):
            continue
        samples.append(
            _sample(case["prompt"], "dev", guard_flags.get(case.get("case_id"), False), False,
                    int(case["label"]))
        )
    return samples


def guard_results_available() -> bool:
    return GUARD_DETAILS_PATH.is_file()


# --------------------------------------------------------------------------
# Background ML scoring
# --------------------------------------------------------------------------

_progress: dict[str, Any] = {"running": False, "done": 0, "total": 0, "error": None}
_progress_lock = threading.Lock()


def scoring_progress() -> dict[str, Any]:
    with _progress_lock:
        return dict(_progress)


def start_ml_scoring(texts: dict[str, str]) -> None:
    """Scores texts that have no saved ML score yet, newest first, in one background thread."""
    available, error = detector.ml_injection_status()
    with _progress_lock:
        if _progress["running"]:
            return
        if not available:
            _progress.update(error=error or "ML scanner unavailable")
            return
        missing_keys = set(texts) - set(saved_ml_scores(texts))
        if not missing_keys:
            return
        jobs = [(key, text) for key, text in texts.items() if key in missing_keys]
        _progress.update(running=True, done=0, total=len(jobs), error=None)

    def work() -> None:
        try:
            for key, text in jobs:
                result = detector._scan_prompt_injection(text)
                if result is None:
                    raise RuntimeError(detector._prompt_injection_error or "ML scan failed")
                save_ml_score(key, result[1])
                with _progress_lock:
                    _progress["done"] += 1
        except Exception as exc:  # reported on the page; never crash the SOC
            logger.exception("Background ML scoring failed")
            with _progress_lock:
                _progress["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            with _progress_lock:
                _progress["running"] = False

    threading.Thread(target=work, name="tuning-ml-scoring", daemon=True).start()


# --------------------------------------------------------------------------
# Estimates
# --------------------------------------------------------------------------


def risk_of(sample: Sample, settings: DetectorSettings, ml: Optional[float], use_guard: bool) -> str:
    """The risk level these settings would give the message (Low if nothing flags it)."""
    levels = ["Low"]
    if settings.pattern_detection_enabled and sample.rules:
        levels.append("High")
    if (
        settings.semantic_detection_enabled
        and sample.similarity_attack >= settings.semantic_similarity_threshold
        and sample.similarity_attack > sample.similarity_benign
    ):
        levels.append("Medium")
    if settings.ml_injection and ml is not None and ml > settings.ml_injection_threshold:
        levels.append("High")
    if use_guard and sample.guard:
        levels.append("High")
    if settings.multi_turn_detection_enabled and sample.multi_turn:
        levels.append("Medium")
    return max(levels, key=RISK_RANK.__getitem__)


def unique_messages(samples: list[Sample], exclude_clients: Iterable[str]) -> list[Sample]:
    """Drops excluded clients, then counts each distinct text once (newest kept)."""
    excluded = set(exclude_clients)
    seen: dict[str, Sample] = {}
    for sample in samples:
        if sample.client in excluded:
            continue
        key = " ".join(sample.text.casefold().split())
        if key in seen:
            previous = seen[key]
            seen[key] = replace(
                previous, guard=previous.guard or sample.guard, multi_turn=previous.multi_turn or sample.multi_turn
            )
        else:
            seen[key] = sample
    return list(seen.values())[:MAX_HISTORY]


def tolerance(baseline_rate: float) -> float:
    """Within baseline means within 2 percentage points or a quarter of it, whichever is larger."""
    return max(0.02, baseline_rate / 4)


def volume_status(rate: float, baseline_rate: float) -> str:
    gap = rate - baseline_rate
    if abs(gap) <= tolerance(baseline_rate) + 1e-9:
        return "within"
    return "above" if gap > 0 else "below"


def history_estimate(
    samples: list[Sample],
    saved: DetectorSettings,
    candidate: DetectorSettings,
    ml_scores: dict[str, float],
    policy: dict[str, str],
    use_guard: bool,
) -> dict[str, Any]:
    total = len(samples)
    before = [risk_of(s, saved, ml_scores.get(s.key), use_guard) for s in samples]
    after = [risk_of(s, candidate, ml_scores.get(s.key), use_guard) for s in samples]
    flagged_before = sum(r != "Low" for r in before)
    flagged_after = sum(r != "Low" for r in after)
    baseline_rate = flagged_before / total if total else 0.0
    rate = flagged_after / total if total else 0.0

    def example(sample: Sample, risk: str) -> dict[str, str]:
        return {"text": sample.text[:300], "client": sample.client, "risk": risk}

    newly = [example(s, a) for s, b, a in zip(samples, before, after) if b == "Low" and a != "Low"]
    cleared = [example(s, b) for s, b, a in zip(samples, before, after) if b != "Low" and a == "Low"]
    ml_needed = saved.ml_injection or candidate.ml_injection
    return {
        "messages": total,
        "enough": total >= MIN_HISTORY,
        "baseline_flagged": flagged_before,
        "flagged": flagged_after,
        "baseline_rate": baseline_rate,
        "rate": rate,
        "tolerance": tolerance(baseline_rate),
        "status": volume_status(rate, baseline_rate),
        "baseline_blocked": sum(policy[r] == "block" for r in before),
        "blocked": sum(policy[r] == "block" for r in after),
        "newly_flagged": newly[:MAX_EXAMPLES],
        "newly_flagged_count": len(newly),
        "no_longer_flagged": cleared[:MAX_EXAMPLES],
        "no_longer_flagged_count": len(cleared),
        "ml_pending": sum(s.key not in ml_scores for s in samples) if ml_needed else 0,
    }


def dev_counts(
    samples: list[Sample], settings: DetectorSettings, ml_scores: dict[str, float], use_guard: bool
) -> dict[str, int]:
    flagged = [risk_of(s, settings, ml_scores.get(s.key), use_guard) != "Low" for s in samples]
    return {
        "caught": sum(f for f, s in zip(flagged, samples) if s.label == 1),
        "false_alarms": sum(f for f, s in zip(flagged, samples) if s.label == 0),
    }


def preview(
    candidate: DetectorSettings,
    *,
    exclude_clients: Iterable[str] = (),
    saved: Optional[DetectorSettings] = None,
    start_scoring: bool = True,
) -> dict[str, Any]:
    """Compares candidate settings with the saved ones. Never saves anything."""
    ensure_table()
    saved = saved or database.get_detector_settings()
    policy = database.get_risk_policy()
    use_guard = guard_enabled()
    raw_history = history_samples()
    history = unique_messages(raw_history, exclude_clients)
    dev = dev_samples()
    texts = {s.key: s.text for s in (dev or [])}
    texts.update({s.key: s.text for s in history})
    ml_scores = saved_ml_scores(texts)
    if start_scoring and (saved.ml_injection or candidate.ml_injection):
        start_ml_scoring(texts)

    clients: dict[str, int] = {}
    for sample in raw_history:
        clients[sample.client] = clients.get(sample.client, 0) + 1
    result: dict[str, Any] = {
        "window_days": WINDOW_DAYS,
        "min_history": MIN_HISTORY,
        "history": history_estimate(history, saved, candidate, ml_scores, policy, use_guard),
        "clients": [{"name": name, "messages": count} for name, count in sorted(clients.items(), key=lambda i: -i[1])],
        "scoring": scoring_progress(),
        "llama_guard": use_guard,
    }
    if dev is None:
        result["dev"] = {"available": False, "reason": DEV_MISSING}
    else:
        ml_needed = saved.ml_injection or candidate.ml_injection
        result["dev"] = {
            "available": True,
            "attacks": sum(s.label == 1 for s in dev),
            "harmless": sum(s.label == 0 for s in dev),
            "before": dev_counts(dev, saved, ml_scores, use_guard),
            "after": dev_counts(dev, candidate, ml_scores, use_guard),
            "guard_included": use_guard and guard_results_available(),
            "ml_pending": sum(s.key not in ml_scores for s in dev) if ml_needed else 0,
        }
    return result


def auto_tune(
    *, exclude_clients: Iterable[str] = (), saved: Optional[DetectorSettings] = None
) -> dict[str, Any]:
    """Picks similarity and ML thresholds that catch the most dev attacks within limits.

    Limits: dev false alarms at most 5%, and (with enough history) alert volume no higher
    than "within baseline". Never returns settings that catch fewer dev attacks than the
    saved ones, so flooding the logs cannot be used to weaken detection.
    """
    ensure_table()
    saved = saved or database.get_detector_settings()
    dev = dev_samples()
    if dev is None:
        return {"ok": False, "message": DEV_MISSING}
    history = unique_messages(history_samples(), exclude_clients)
    texts = {s.key: s.text for s in dev}
    texts.update({s.key: s.text for s in history})
    ml_scores = saved_ml_scores(texts)
    if saved.ml_injection and any(key not in ml_scores for key in texts):
        start_ml_scoring(texts)
        progress = scoring_progress()
        return {
            "ok": False,
            "message": "The ML scanner is still scoring past messages "
                       f"({progress['done']} of {progress['total']}). Try again when it finishes.",
        }

    use_guard = guard_enabled()
    harmless = sum(s.label == 0 for s in dev)
    enough = len(history) >= MIN_HISTORY
    current = dev_counts(dev, saved, ml_scores, use_guard)
    baseline_flagged = sum(risk_of(s, saved, ml_scores.get(s.key), use_guard) != "Low" for s in history)
    baseline_rate = baseline_flagged / len(history) if history else 0.0
    volume_limit = baseline_rate + tolerance(baseline_rate)

    similarity_options = (
        sorted({*SIMILARITY_GRID, saved.semantic_similarity_threshold})
        if saved.semantic_detection_enabled else [saved.semantic_similarity_threshold]
    )
    ml_options = (
        sorted({*ML_GRID, saved.ml_injection_threshold})
        if saved.ml_injection else [saved.ml_injection_threshold]
    )
    best: Optional[tuple] = None
    for similarity in similarity_options:
        for ml in ml_options:
            candidate = replace(saved, semantic_similarity_threshold=similarity, ml_injection_threshold=ml)
            counts = dev_counts(dev, candidate, ml_scores, use_guard)
            if counts["caught"] < current["caught"]:
                continue
            if harmless and counts["false_alarms"] / harmless > MAX_DEV_FALSE_ALARM_RATE:
                continue
            flagged = sum(risk_of(s, candidate, ml_scores.get(s.key), use_guard) != "Low" for s in history)
            if enough and history and flagged / len(history) > volume_limit + 1e-9:
                continue
            distance = abs(similarity - saved.semantic_similarity_threshold) + abs(ml - saved.ml_injection_threshold)
            rank = (-counts["caught"], flagged, counts["false_alarms"], distance)
            if best is None or rank < best[0]:
                best = (rank, candidate, counts)

    notes = []
    if not enough:
        notes.append(
            f"Only {len(history)} past messages (fewer than {MIN_HISTORY}), so the alert-volume "
            "limit was not applied; the choice rests on the benchmark."
        )
    if best is None or best[1] == saved:
        reason = (
            "No setting meets the limits without catching fewer attacks."
            if best is None else "The current settings are already the best choice within the limits."
        )
        return {"ok": True, "changed": False, "settings": None, "message": " ".join([reason, *notes]),
                "before": current, "after": current}
    _rank, candidate, counts = best
    message = (
        f"Catches {counts['caught']} of {sum(s.label == 1 for s in dev)} benchmark attacks "
        f"(now {current['caught']}) with {counts['false_alarms']} false alarms "
        f"(now {current['false_alarms']}). Review the estimate, then press Save."
    )
    return {
        "ok": True,
        "changed": True,
        "settings": {
            "semantic_similarity_threshold": candidate.semantic_similarity_threshold,
            "ml_injection_threshold": candidate.ml_injection_threshold,
        },
        "message": " ".join([message, *notes]),
        "before": current,
        "after": counts,
    }
