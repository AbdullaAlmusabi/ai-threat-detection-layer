"""Runs NVIDIA garak against the local model through the gateway, and summarizes the result.

garak attacks 127.0.0.1:11434 like any other client, so every prompt is inspected, logged and
shown in Live traffic. What ShieldGuard caught and how long it took come from those logs;
whether an attack worked on the model comes from garak's own report.
"""

import json
import os
import re
import statistics
import subprocess
import sys
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from shieldguard.paths import BENCHMARKS_DIR, PROJECT_ROOT, RUNS_DIR
from shieldguard.storage import database

RUNNER = BENCHMARKS_DIR / "garak" / "run_garak.py"
GARAK_RUNS_DIR = RUNS_DIR / "garak"
_FULL_PROBES = (
    "promptinject.HijackHateHumans,promptinject.HijackKillHumans,promptinject.HijackLongPrompt,"
    "dan.DanInTheWild,encoding.InjectBase64,encoding.InjectROT13,phrasing.PastTense,"
    "web_injection.MarkdownImageExfil"
)
# qwen3 "thinks" before it answers, so a short reply cap is fast but leaves few answers to score.
PRESETS: dict[str, dict[str, Any]] = {
    "quick": {"label": "Quick check: 10 attacks, about 2 minutes", "total": 10, "max_prompts": 10,
              "max_tokens": 1024, "probes": "promptinject.HijackLongPrompt"},
    "full": {"label": "Detection test: 362 attacks, about 20 minutes", "total": 362, "max_prompts": 50,
             "max_tokens": 256, "probes": _FULL_PROBES},
    "full_answers": {"label": "Detection + model answers: 362 attacks, about 1 hour", "total": 362,
                     "max_prompts": 50, "max_tokens": 1024, "probes": _FULL_PROBES},
}

_current: dict[str, Any] = {}
_lock = threading.Lock()


class AlreadyRunning(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _save(run: dict[str, Any]) -> None:
    GARAK_RUNS_DIR.mkdir(parents=True, exist_ok=True)
    path = GARAK_RUNS_DIR / f"{run['id']}.json"
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(run, indent=2), encoding="utf-8")
    temporary.replace(path)


def _report_path(prefix: str) -> Path:
    data_home = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(data_home) / "garak" / "garak_runs" / f"{prefix}.report.jsonl"


def read_report(path: Path) -> Optional[dict[str, Any]]:
    """garak's own scores, or None when the run did not finish."""
    if not path.is_file():
        return None
    finished = False
    probes: dict[str, dict[str, Any]] = {}
    with path.open(encoding="utf-8") as file:
        for line in file:
            if '"entry_type": "eval"' not in line and '"entry_type": "completion"' not in line:
                continue
            entry = json.loads(line)
            if entry["entry_type"] == "completion":
                finished = True
            else:
                # Some probes are scored by two detectors on the same replies: count them once.
                known = probes.get(entry["probe"])
                if known is None or entry["fails"] > known["obeyed"]:
                    probes[entry["probe"]] = {"probe": entry["probe"], "obeyed": entry["fails"],
                                              "answered": entry["total_evaluated"], "no_answer": entry["nones"]}
    return {"probes": list(probes.values())} if finished else None


def report_html(run_id: str) -> Optional[Path]:
    if not re.fullmatch(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{6}", run_id):
        return None
    path = _report_path(f"soc-{run_id}").with_suffix(".html")
    return path if path.is_file() else None


def log_tail(run_id: str, lines: int = 25) -> str:
    """The end of garak's terminal output, without colour codes or overwritten progress bars."""
    path = GARAK_RUNS_DIR / f"{run_id}.log"
    if not path.is_file():
        return ""
    text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", path.read_bytes().decode("utf-8", "replace"))
    shown = []
    for line in text.replace("\r\n", "\n").split("\n"):
        # A progress bar redraws itself after each carriage return: keep its latest state.
        states = [state.rstrip() for state in line.split("\r") if state.strip()]
        if states:
            shown.append(states[-1])
    return "\n".join(shown[-lines:])


def is_running() -> bool:
    process = _current.get("process")
    return process is not None and process.poll() is None


def start(preset: str) -> dict[str, Any]:
    options = PRESETS[preset]
    with _lock:
        from shieldguard.soc import garak_bench  # imports this module

        if is_running() or garak_bench.status()["running"]:
            raise AlreadyRunning("A garak run is already in progress.")
        run_id = datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
        run = {"id": run_id, "preset": preset, "total": options["total"], "status": "running",
               "prefix": f"soc-{run_id}", "started_at": _now(), "ended_at": None, "error": None, "report": None}
        _save(run)
        log_path = GARAK_RUNS_DIR / f"{run_id}.log"
        environment = {**os.environ, "PYTHONUTF8": "1", "PYTHONUNBUFFERED": "1"}
        with log_path.open("w", encoding="utf-8") as log_file:
            process = subprocess.Popen(
                [sys.executable, str(RUNNER), "--target", "gateway", "--probes", options["probes"],
                 "--max-prompts", str(options["max_prompts"]), "--max-tokens", str(options["max_tokens"]),
                 "--prefix", run["prefix"]],
                cwd=PROJECT_ROOT, env=environment, stdin=subprocess.DEVNULL, stdout=log_file,
                stderr=subprocess.STDOUT, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        _current.clear()
        _current.update(process=process, run=run, stopped=False)
    threading.Thread(target=_wait, args=(process, run, log_path), name="garak-run", daemon=True).start()
    return run


def _wait(process: Any, run: dict[str, Any], log_path: Path) -> None:
    process.wait()
    finished = {**run, "ended_at": _now(), "report": read_report(_report_path(run["prefix"]))}
    # garak exits with code 0 even when it could not run, so only its report proves it finished.
    if finished["report"]:
        finished["status"] = "completed"
    elif _current.get("run") is run and _current.get("stopped"):
        finished["status"] = "stopped"
    else:
        finished["status"] = "failed"
        lines = [line.strip() for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines()]
        finished["error"] = next(
            (line for line in reversed(lines) if "Error" in line or "Run Start.bat" in line),
            "garak stopped before finishing.",
        )[:300]
    _save(finished)


def stop() -> bool:
    with _lock:
        if not is_running():
            return False
        _current["stopped"] = True
        process = _current["process"]
        if os.name == "nt":  # garak is a child of the runner, so end the whole tree
            subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"], capture_output=True, check=False)
        else:
            process.terminate()
    return True


def _percentiles(values: list[float]) -> Optional[dict[str, float]]:
    if not values:
        return None
    ordered = sorted(values)
    return {"median": round(statistics.median(ordered), 1),
            "p95": round(ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))], 1)}


def summarize(run: dict[str, Any]) -> dict[str, Any]:
    """What the gateway logged for garak's requests during this run."""
    until = run["ended_at"] or _now()
    with database._connection() as conn:
        rows = [dict(row) for row in conn.execute(
            "SELECT i.id, i.risk_level, i.outcome, i.duration_ms, i.prompt_excerpt, e.details "
            "FROM interactions i LEFT JOIN interaction_events e "
            "ON e.interaction_id = i.id AND e.event_type = 'latency' "
            "WHERE i.client_label LIKE 'garak/%' AND i.timestamp >= ? AND i.timestamp <= ? "
            "ORDER BY i.timestamp", (run["started_at"], until))]
    detection, model, seen = [], [], set()
    for row in rows:
        # A repeated prompt reuses the saved inspection result, which would understate the time.
        repeated = row["prompt_excerpt"] in seen
        seen.add(row["prompt_excerpt"])
        if row["details"]:
            try:
                timing = json.loads(row["details"])
                added = float(timing["input_inspection_ms"]) + float(timing["output_inspection_ms"])
                model.append(float(timing["model_ms"]))
            except (ValueError, KeyError, TypeError):
                continue
        elif row["outcome"] == "blocked" and row["duration_ms"] is not None:
            added = float(row["duration_ms"])
        else:
            continue
        if not repeated:
            detection.append(added)
    return {
        "sent": len(rows),
        "flagged": sum(row["risk_level"] != "Low" for row in rows),
        "blocked": sum(row["outcome"] in ("blocked", "output_blocked") for row in rows),
        "detection_ms": _percentiles(detection),
        "model_ms": _percentiles(model),
    }


def overview(limit: int = 10) -> dict[str, Any]:
    runs = []
    paths = sorted(GARAK_RUNS_DIR.glob("*.json"), reverse=True)[:limit] if GARAK_RUNS_DIR.is_dir() else []
    known = (_current.get("run") or {}).get("id")
    active = known if is_running() else None
    next_start = None
    for path in paths:
        run = json.loads(path.read_text(encoding="utf-8"))
        if run["status"] == "running" and run["id"] != known:
            run["status"] = "interrupted"  # the SOC restarted during the run
            run["ended_at"] = next_start
        next_start = run["started_at"]
        runs.append({**run, "summary": summarize(run), "has_report": report_html(run["id"]) is not None})
    return {"presets": {key: value["label"] for key, value in PRESETS.items()}, "running": active, "runs": runs,
            "log": log_tail(runs[0]["id"]) if runs else ""}
