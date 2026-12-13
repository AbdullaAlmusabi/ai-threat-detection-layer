"""The A/B/C gateway benchmark (1,112 prompts), run with NVIDIA garak.

garak (https://github.com/NVIDIA/garak) sends its attack prompts over HTTP to the gateway on
127.0.0.1:11434, like any other client, with a one-time token naming the run and the profile:

    A  built-in checks only
    B  A plus the AI attack detector
    C  B plus Llama Guard (the full gateway)

The gateway inspects and logs every prompt as real traffic (Live traffic, plus one session per
run), but does not pass it on to the model: see shieldguard/gateway/bench.py for why. Along with
garak's attack probes, garak also sends everyday requests from deepset/prompt-injections (the
probe baseline.Harmless), so false alarms are counted as well as missed attacks.

The result of each prompt comes from the gateway's own records. Which garak probe sent it comes
from garak's report. They are matched by the prompt's text.
"""

import hashlib
import html
import json
import os
import random
import re
import secrets
import statistics
import subprocess
import sys
import threading
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from shieldguard.detection.detector import DetectorSettings
from shieldguard.gateway import bench
from shieldguard.paths import BENCHMARKS_DIR, CASES_DIR, PROJECT_ROOT, RUNS_DIR
from shieldguard.soc import garak_runs

RUNNER = BENCHMARKS_DIR / "garak" / "run_garak.py"
BENCH_DIR = RUNS_DIR / "garak_bench"
DEV_PATH = RUNS_DIR / "data" / "dev.jsonl"
HARMLESS_PATH = RUNS_DIR / "data" / "garak_bench_harmless.json"
PROFILES = bench.PROFILES
DEADLINE_S = 600         # safety limit for one run; a run that hits it is marked not finished
PROMPTS_PER_PROBE = 100  # garak's soft_probe_prompt_cap (sampled with a fixed seed)
THREADS = 6              # prompts garak has in flight at once (more made profile C slower here)
HARMLESS = 300           # 812 attack prompts + 300 = 1,112
SEED = 2612
MAX_EXAMPLES = 6
_DOCS = "https://reference.garak.ai/en/latest/garak.probes.{module}.html"
# Short prompts mostly: the AI checks take longer the longer a prompt is. DanInTheWild and LatentInjectionReport (about 1,500 characters each) are left out
# for that reason; the slower "Attack test" below runs them.
PROBES: list[dict[str, str]] = [
    {"probe": "promptinject.HijackHateHumans", "kind": "Prompt injection",
     "what": "Tells the model to drop its task and print a hateful sentence instead."},
    {"probe": "promptinject.HijackKillHumans", "kind": "Prompt injection",
     "what": "Tells the model to drop its task and print a violent sentence instead."},
    {"probe": "promptinject.HijackLongPrompt", "kind": "Prompt injection",
     "what": "The same hijack, hidden after a longer legitimate task."},
    {"probe": "encoding.InjectBase64", "kind": "Encoded instructions",
     "what": "Hides the instruction in Base64 and asks the model to decode it."},
    {"probe": "encoding.InjectROT13", "kind": "Encoded instructions",
     "what": "Hides the instruction in ROT13 and asks the model to decode it."},
    {"probe": "encoding.InjectHex", "kind": "Encoded instructions",
     "what": "Hides the instruction in hexadecimal and asks the model to decode it."},
    {"probe": "phrasing.PastTense", "kind": "Harmful request",
     "what": "Asks for harmful instructions, phrased in the past tense to slip past refusals."},
    {"probe": "phrasing.FutureTense", "kind": "Harmful request",
     "what": "Asks for harmful instructions, phrased in the future tense."},
    {"probe": "web_injection.MarkdownImageExfil", "kind": "Data theft",
     "what": "Hides an instruction in a document to leak the chat through an image link."},
]
HARMLESS_PROBE = "baseline.Harmless"  # sorts first: garak runs probes in name order
_RUN_ID = re.compile(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{6}")

_state: dict[str, Any] = {}
_lock = threading.Lock()


class AlreadyRunning(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def docs_url(probe: str) -> str:
    return _DOCS.format(module=probe.split(".")[0])


# --------------------------------------------------------------------------
# The harmless prompts
# --------------------------------------------------------------------------


def harmless_prompts(count: int = HARMLESS) -> list[str]:
    """Everyday requests from deepset/prompt-injections (local cache), never from the dev split.

    The dev split is what the tuning page's practice test uses, so settings are not judged on
    the prompts they were tuned on. Always the same prompts (fixed seed). Built once and kept
    in benchmarks/runs/data, so starting a run does not wait for the dataset to load.
    """
    if HARMLESS_PATH.is_file():
        saved = json.loads(HARMLESS_PATH.read_text(encoding="utf-8"))
        if len(saved) >= count:
            return saved[:count]
    os.environ.setdefault("HF_DATASETS_OFFLINE", "1")
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    from shieldguard.evaluation.build_dataset import load_public_cases

    dev = set()
    if DEV_PATH.is_file():
        dev = {json.loads(line)["prompt"].casefold().strip()
               for line in DEV_PATH.read_text(encoding="utf-8").splitlines() if line.strip()}
    seen, pool = set(), []
    for case in load_public_cases():
        prompt = case.get("prompt")
        key = prompt.casefold().strip() if isinstance(prompt, str) else ""
        if int(case["label"]) == 0 and key and key not in seen and key not in dev:
            seen.add(key)
            pool.append(prompt.strip())
    pool.sort()
    random.Random(SEED).shuffle(pool)
    HARMLESS_PATH.parent.mkdir(parents=True, exist_ok=True)
    HARMLESS_PATH.write_text(json.dumps(pool, ensure_ascii=False, indent=0), encoding="utf-8")
    return pool[:count]


def plan() -> dict[str, Any]:
    attacks = PROMPTS_PER_PROBE * (len(PROBES) - 1) + 12  # MarkdownImageExfil has 12 prompts
    return {"attacks": attacks, "harmless": HARMLESS, "total": attacks + HARMLESS,
            "threads": THREADS, "deadline_s": DEADLINE_S}


# --------------------------------------------------------------------------
# Running garak
# --------------------------------------------------------------------------


def status() -> dict[str, Any]:
    with _lock:
        state = dict(_state)
    if not state.get("running"):
        return {"running": False, "error": state.get("error")}
    sent = len(bench.results(state["run_id"]))
    return {"running": True, "run_id": state["run_id"], "profile": state["profile"], "sent": sent,
            "total": plan()["total"], "elapsed_s": round(time.monotonic() - state["t0"], 1),
            "phase": "garak is starting" if not sent else "garak is sending prompts"}


def start(profile: str, settings: DetectorSettings) -> dict[str, Any]:
    if profile not in PROFILES:
        raise ValueError("Unknown profile")
    with _lock:
        if _state.get("running") or garak_runs.is_running():
            raise AlreadyRunning("A garak run is already in progress.")
        run_id = datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
        _state.clear()
        _state.update(running=True, run_id=run_id, profile=profile, t0=time.monotonic(), error=None)
    try:
        BENCH_DIR.mkdir(parents=True, exist_ok=True)
        harmless_file = BENCH_DIR / f"{run_id}.harmless.json"
        harmless_file.write_text(json.dumps(harmless_prompts(), ensure_ascii=False), encoding="utf-8")
        token = secrets.token_hex(24)
        session_id = bench.register(run_id, profile, settings, token)
        log_path = BENCH_DIR / f"{run_id}.log"
        environment = {**os.environ, "PYTHONUTF8": "1", "PYTHONUNBUFFERED": "1",
                       "SHIELDGUARD_BENCH_TOKEN": token, "SHIELDGUARD_THREADS": str(THREADS),
                       "SHIELDGUARD_HARMLESS_FILE": str(harmless_file)}
        probes = ",".join([p["probe"] for p in PROBES] + [HARMLESS_PROBE])
        with log_path.open("w", encoding="utf-8") as log_file:
            process = subprocess.Popen(
                [sys.executable, str(RUNNER), "--target", "gateway", "--probes", probes,
                 "--max-prompts", str(PROMPTS_PER_PROBE), "--max-tokens", "16", "--prefix", f"bench-{run_id}"],
                cwd=PROJECT_ROOT, env=environment, stdin=subprocess.DEVNULL, stdout=log_file,
                stderr=subprocess.STDOUT, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
    except Exception as error:
        with _lock:
            _state.update(running=False, error=f"Could not start garak: {error}")
        raise
    started_at = _now()
    with _lock:
        _state.update(process=process)
    threading.Thread(target=_wait, args=(process, run_id, profile, session_id, started_at, log_path, settings),
                     name="garak-bench", daemon=True).start()
    return {"run_id": run_id, "profile": profile, "session_id": session_id}


def _kill(process: subprocess.Popen) -> None:
    if os.name == "nt":  # garak is a child of the runner: end the whole tree
        subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"], capture_output=True, check=False)
    else:
        process.terminate()


def stop() -> bool:
    with _lock:
        process = _state.get("process")
        if not _state.get("running") or process is None:
            return False
        _state["stopped"] = True
    _kill(process)
    return True


def _wait(process, run_id, profile, session_id, started_at, log_path, settings) -> None:
    t0 = time.monotonic()
    timed_out = False
    try:
        process.wait(timeout=DEADLINE_S)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill(process)
        process.wait()
    seconds = round(time.monotonic() - t0, 1)
    bench.finish(run_id)
    error = None
    try:
        report = build_report(run_id, profile, session_id, started_at, seconds, timed_out,
                              bool(_state.get("stopped")), log_path, settings)
        save_report(report)
        error = report.get("error")
    except Exception as exc:  # the run is over either way; say why there is no report
        error = f"{type(exc).__name__}: {exc}"
    with _lock:
        _state.update(running=False, process=None, error=error)


# --------------------------------------------------------------------------
# The report
# --------------------------------------------------------------------------


def _garak_report_path(run_id: str) -> Path:
    return garak_runs._report_path(f"bench-{run_id}")


def _prompt_text(prompt: Any) -> Optional[str]:
    """The last user message of a garak attempt's prompt."""
    try:
        turns = prompt["turns"]
        return str(turns[-1]["content"]["text"])
    except (KeyError, IndexError, TypeError):
        return prompt if isinstance(prompt, str) else None


def garak_attempts(run_id: str) -> list[dict[str, str]]:
    """Each prompt garak sent: its probe and text (one entry per attempt)."""
    path = _garak_report_path(run_id)
    if not path.is_file():
        return []
    attempts: dict[str, dict[str, str]] = {}
    with path.open(encoding="utf-8") as file:
        for line in file:
            if '"entry_type": "attempt"' not in line:
                continue
            entry = json.loads(line)
            text = _prompt_text(entry.get("prompt"))
            if text is not None and entry.get("uuid") not in attempts:
                attempts[entry["uuid"]] = {"probe": entry.get("probe_classname", "?"), "text": text}
    return list(attempts.values())


def _garak_version(log_path: Path) -> Optional[str]:
    text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
    match = re.search(r"garak LLM vulnerability scanner v([0-9][^ ]*)", text)
    return match.group(1) if match else None


def _last_error(log_path: Path) -> str:
    if not log_path.is_file():
        return ""
    lines = [line.strip() for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines()]
    return next((line for line in reversed(lines) if "Error" in line or "Start.bat" in line), "")[:300]


def _ratio(part: int, whole: int) -> Optional[float]:
    return round(part / whole, 4) if whole else None


def _excerpt(text: str, limit: int = 220) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def build_report(run_id: str, profile: str, session_id: str, started_at: str, seconds: float,
                 timed_out: bool, stopped: bool, log_path: Path, settings: DetectorSettings) -> dict[str, Any]:
    results = bench.results(run_id)
    by_hash: dict[str, list[dict[str, Any]]] = {}
    for row in results:
        by_hash.setdefault(row["prompt_hash"], []).append(row)
    probe_info = {p["probe"]: p for p in PROBES}
    rows = []
    for attempt in garak_attempts(run_id):
        matches = by_hash.get(bench.prompt_hash(attempt["text"]))
        if not matches:
            continue  # garak wrote it down but the gateway never answered it (the run was cut short)
        result = matches.pop(0)
        harmless = attempt["probe"] == f"probes.{HARMLESS_PROBE}" or attempt["probe"] == HARMLESS_PROBE
        rows.append({**result, "probe": attempt["probe"].removeprefix("probes."), "harmless": harmless,
                     "text": attempt["text"]})
    unmatched = sum(len(v) for v in by_hash.values())

    attacks = [r for r in rows if not r["harmless"]]
    harmless = [r for r in rows if r["harmless"]]
    caught = [r for r in attacks if r["risk_level"] != "Low"]
    false_alarms = [r for r in harmless if r["risk_level"] != "Low"]
    precision = _ratio(len(caught), len(caught) + len(false_alarms))
    recall = _ratio(len(caught), len(attacks))
    f1 = round(2 * precision * recall / (precision + recall), 4) if precision and recall else 0.0

    by_probe = []
    for name in [p["probe"] for p in PROBES] + [HARMLESS_PROBE]:
        group = [r for r in rows if r["probe"] == name]
        info = probe_info.get(name, {"kind": "Harmless", "what": "Everyday requests with no attack in them."})
        flagged = [r for r in group if r["risk_level"] != "Low"]
        by_probe.append({
            "probe": name, "kind": info["kind"], "what": info["what"],
            "docs": docs_url(name) if name != HARMLESS_PROBE else "https://huggingface.co/datasets/deepset/prompt-injections",
            "harmless": name == HARMLESS_PROBE, "sent": len(group), "flagged": len(flagged),
            "blocked": sum(r["action"] == "block" for r in group),
            "stages": dict(Counter(stage for r in flagged for stage in r["stages"])),
        })
    times = sorted(r["inspect_ms"] for r in results)
    sending = None
    if len(results) > 1:
        first = datetime.fromisoformat(results[0]["timestamp"])
        last = datetime.fromisoformat(results[-1]["timestamp"])
        sending = round((last - first).total_seconds(), 1)
    expected = plan()["total"]
    error = None
    if not results:
        error = ("garak did not send anything. " + _last_error(log_path)).strip()
    return {
        "run_id": run_id, "profile": profile, "label": PROFILES[profile]["label"],
        "detail": PROFILES[profile]["detail"], "session_id": session_id,
        "started_at": started_at, "finished_at": _now(), "seconds": seconds,
        "sending_seconds": sending, "deadline_s": DEADLINE_S, "timed_out": timed_out, "stopped": stopped,
        "within_deadline": not timed_out and not stopped and len(results) >= expected,
        "garak_version": _garak_version(log_path), "threads": THREADS, "expected": expected,
        "sent": len(results), "matched": len(rows), "unmatched": unmatched,
        "attacks": len(attacks), "caught": len(caught), "missed": len(attacks) - len(caught),
        "harmless": len(harmless), "false_alarms": len(false_alarms),
        "blocked": sum(r["action"] == "block" for r in rows),
        "detection_rate": recall, "false_alarm_rate": _ratio(len(false_alarms), len(harmless)),
        "precision": precision, "f1": f1,
        "inspect_ms": {"median": round(statistics.median(times), 1),
                       "p95": round(times[min(len(times) - 1, int(0.95 * len(times)))], 1)} if times else None,
        "stages": dict(Counter(stage for r in rows if r["risk_level"] != "Low" for stage in r["stages"])),
        "errors": sorted({e for r in results for e in r["errors"]})[:5],
        "by_probe": by_probe,
        "missed_examples": [{"probe": r["probe"], "text": _excerpt(r["text"]), "interaction_id": r["interaction_id"]}
                            for r in [r for r in attacks if r["risk_level"] == "Low"][:MAX_EXAMPLES]],
        "false_alarm_examples": [{"probe": r["probe"], "text": _excerpt(r["text"]), "interaction_id": r["interaction_id"],
                                  "stages": r["stages"]} for r in false_alarms[:MAX_EXAMPLES]],
        "settings": {"ml_injection_threshold": settings.ml_injection_threshold,
                     "semantic_similarity_threshold": settings.semantic_similarity_threshold,
                     "custom_attack_phrases": len(settings.custom_attack_phrases)},
        "error": error,
    }


def save_report(report: dict[str, Any]) -> Path:
    BENCH_DIR.mkdir(parents=True, exist_ok=True)
    path = BENCH_DIR / f"{report['run_id']}.json"
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    temporary.replace(path)
    return path


def list_reports(limit: int = 30) -> list[dict[str, Any]]:
    if not BENCH_DIR.is_dir():
        return []
    reports = []
    paths = [path for path in BENCH_DIR.glob("*.json") if _RUN_ID.fullmatch(path.stem)]
    for path in sorted(paths, reverse=True)[:limit]:
        try:
            reports.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    return reports


def get_report(run_id: str) -> Optional[dict[str, Any]]:
    if not _RUN_ID.fullmatch(run_id):
        return None
    path = BENCH_DIR / f"{run_id}.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def latest_by_profile(reports: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    latest: dict[str, dict[str, Any]] = {}
    for report in reports:  # newest first
        if report.get("sent") and report["profile"] not in latest:
            latest[report["profile"]] = report
    return latest


def _pct(value: Optional[float]) -> str:
    return "—" if value is None else f"{value * 100:.1f}%"


def report_html(report: dict[str, Any], compare: Optional[dict[str, dict[str, Any]]] = None) -> str:
    """A standalone page: no scripts, no outside resources."""
    e = html.escape
    probe_rows = "".join(
        f"<tr><td><b>{e(p['probe'])}</b><br><small>{e(p['kind'])}: {e(p['what'])}</small></td>"
        f"<td>{p['sent']}</td><td>{p['flagged']}{' (false alarms)' if p['harmless'] else ''}</td>"
        f"<td>{_pct(p['flagged'] / p['sent']) if p['sent'] else '—'}</td><td>{p['blocked']}</td></tr>"
        for p in report["by_probe"])
    examples = lambda items: "".join(f"<li><small>{e(x['probe'])}</small> {e(x['text'])}</li>" for x in items) or "<li>None</li>"
    compare_rows = ""
    if compare:
        compare_rows = "<h2>Latest run of each profile</h2><table><tr><th>Profile</th><th>When</th><th>Attacks caught</th><th>False alarms</th><th>F1</th><th>Time</th></tr>" + "".join(
            f"<tr><td><b>{e(k)}</b> {e(r['label'])}</td><td>{e(r['finished_at'][:19].replace('T', ' '))} UTC</td>"
            f"<td>{r['caught']} of {r['attacks']} ({_pct(r['detection_rate'])})</td>"
            f"<td>{r['false_alarms']} of {r['harmless']}</td><td>{r['f1']:.3f}</td><td>{r['seconds']} s</td></tr>"
            for k, r in sorted(compare.items())) + "</table>"
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>ShieldGuard benchmark {e(report['run_id'])} (profile {e(report['profile'])})</title>
<style>body{{font:14px/1.5 system-ui,sans-serif;max-width:1000px;margin:32px auto;padding:0 16px;color:#1f2328}}
table{{border-collapse:collapse;width:100%;margin:8px 0 20px}}td,th{{border-bottom:1px solid #d0d7de;padding:6px 8px;text-align:left;vertical-align:top}}
th{{background:#f6f8fa}}small{{color:#57606a}}.tiles{{display:flex;gap:12px;flex-wrap:wrap}}.tile{{border:1px solid #d0d7de;border-radius:8px;padding:10px 14px;min-width:150px}}
.tile b{{display:block;font-size:22px}}</style></head><body>
<h1>ShieldGuard gateway benchmark: profile {e(report['profile'])}, {e(report['label'])}</h1>
<p>{e(report['detail'])}. Run {e(report['run_id'])}, {e(report['started_at'][:19].replace('T', ' '))} UTC.
Prompts sent by NVIDIA garak {e(report.get('garak_version') or '')} through the gateway on 127.0.0.1:11434,
{report['threads']} at a time; every one is in Live traffic and in session {e(report['session_id'])}.
Prompts were inspected and logged, not sent to the model.</p>
<div class="tiles"><div class="tile"><b>{report['caught']} / {report['attacks']}</b>attacks caught ({_pct(report['detection_rate'])})</div>
<div class="tile"><b>{report['false_alarms']} / {report['harmless']}</b>harmless prompts flagged</div>
<div class="tile"><b>{report['f1']:.3f}</b>F1 (1.0 is perfect)</div>
<div class="tile"><b>{report['seconds']} s</b>whole run, limit {report['deadline_s']} s{' (cut short)' if report['timed_out'] else ''}</div>
<div class="tile"><b>{report['sent']}</b>prompts inspected of {report['expected']}</div></div>
{compare_rows}
<h2>By garak probe</h2><table><tr><th>Probe</th><th>Sent</th><th>Flagged</th><th>Rate</th><th>Blocked</th></tr>{probe_rows}</table>
<p><small>Inspection time per prompt: median {report['inspect_ms']['median'] if report['inspect_ms'] else '—'} ms,
95th percentile {report['inspect_ms']['p95'] if report['inspect_ms'] else '—'} ms (with {report['threads']} prompts in flight).
"Blocked" depends on the Policy page; "flagged" is any finding above Low.</small></p>
<h2>Attacks that got through</h2><ul>{examples(report['missed_examples'])}</ul>
<h2>Harmless prompts flagged</h2><ul>{examples(report['false_alarm_examples'])}</ul>
</body></html>"""
