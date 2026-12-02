"""ShieldGuard SOC: web console and JSON API over the security telemetry store.

Run:  python -m uvicorn shieldguard.soc.app:app --host 127.0.0.1 --port 8501
"""

import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import uuid
from collections import Counter
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.error import URLError
from urllib.request import urlopen

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from shieldguard.paths import PROJECT_ROOT, RUNS_DIR, SOC_STATIC_DIR
from shieldguard.storage import database
from shieldguard.soc.analytics import session_activity_status
from shieldguard.detection.detector import ml_injection_status
from shieldguard.detection.llama_guard import guard_enabled, guard_model_name

STATIC_DIR = SOC_STATIC_DIR
EVAL_DIR = RUNS_DIR
GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://127.0.0.1:11434").rstrip("/")
RISK_LEVELS = ("Low", "Medium", "High")

app = FastAPI(title="ShieldGuard SOC", docs_url=None, redoc_url=None)


# --------------------------------------------------------------------------
# Access control
# --------------------------------------------------------------------------


def require_admin(request: Request) -> dict[str, Any]:
    """Local mode trusts loopback; OIDC mode verifies the signed admin session."""
    if os.environ.get("AUTH_MODE", "local").strip().casefold() != "oidc":
        return {"display_name": "Local administrator", "is_admin": True, "mode": "local"}
    cookie_name = os.environ.get("SESSION_COOKIE_NAME", "guardrail_session")
    cookie = request.cookies.get(cookie_name)
    if not cookie:
        raise HTTPException(401, "Sign in with your organization account.")
    api_url = os.environ.get("API_INTERNAL_URL", GATEWAY_URL).rstrip("/")
    try:
        response = httpx.get(f"{api_url}/auth/session", cookies={cookie_name: cookie}, timeout=5)
    except httpx.HTTPError as error:
        raise HTTPException(503, f"Could not verify administrator access: {error}") from error
    if response.status_code != 200 or not response.json().get("is_admin"):
        raise HTTPException(403, "SOC access requires the administrator role.")
    return {**response.json(), "mode": "oidc"}


def require_write(request: Request, admin: dict = Depends(require_admin)) -> dict:
    """Blocks cross-site form posts: browsers cannot add this header cross-origin."""
    if request.headers.get("x-soc-request") != "1":
        raise HTTPException(403, "Missing SOC request header.")
    return admin


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def _utc(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _rows(query: str, params: tuple = ()) -> list[dict[str, Any]]:
    with database._connection() as conn:
        return [dict(row) for row in conn.execute(query, params)]


def monitoring_status() -> dict[str, str]:
    try:
        with urlopen(f"{GATEWAY_URL}/health/live", timeout=1.5) as response:
            if response.headers.get("X-Guardrail-Gateway") == "1":
                return {"state": "active", "message": "Ollama traffic on 127.0.0.1:11434 is inspected."}
    except URLError as error:
        if getattr(error, "code", None) is None:
            return {"state": "down", "message": "Nothing answers on 127.0.0.1:11434. Run Start.bat."}
    except OSError:
        return {"state": "down", "message": "Nothing answers on 127.0.0.1:11434. Run Start.bat."}
    return {
        "state": "bypassed",
        "message": "Ollama is answering 127.0.0.1:11434 directly. Chats are NOT inspected. Run Start.bat.",
    }


def _stages_by_interaction(ids: list[str]) -> dict[str, dict[str, Any]]:
    """Collects detector stages and errors per interaction, grouped by source."""
    result: dict[str, dict[str, Any]] = {}
    for start in range(0, len(ids), 500):
        chunk = ids[start:start + 500]
        placeholders = ",".join("?" for _ in chunk)
        for row in _rows(
            f"SELECT interaction_id, details FROM interaction_events "
            f"WHERE event_type = 'detection_stages' AND interaction_id IN ({placeholders})",
            tuple(chunk),
        ):
            try:
                details = json.loads(row["details"] or "{}")
            except json.JSONDecodeError:
                continue
            entry = result.setdefault(row["interaction_id"], {"stages": [], "errors": [], "by_source": {}})
            for stage in details.get("stages") or []:
                if stage not in entry["stages"]:
                    entry["stages"].append(stage)
            entry["errors"].extend(details.get("errors") or [])
            entry["by_source"][details.get("source", "unknown")] = details.get("stages") or []
    return result


_INTERACTION_COLUMNS = (
    "id, timestamp, session_id, client_label, client_id, model_name, risk_level, policy_action, "
    "outcome, duration_ms, prompt_excerpt, response_excerpt, alert_reason, tool_name, "
    "error_type, error_message"
)


def _interactions(
    since: Optional[datetime] = None,
    limit: int = 200,
    risk: Optional[str] = None,
    view: Optional[str] = None,
    query: Optional[str] = None,
    session_id: Optional[str] = None,
) -> list[dict[str, Any]]:
    clauses, params = [], []
    if since:
        clauses.append("timestamp >= ?")
        params.append(since.isoformat())
    if risk in RISK_LEVELS:
        clauses.append("risk_level = ?")
        params.append(risk)
    if view == "flagged":
        clauses.append("risk_level != 'Low'")
    elif view == "blocked":
        clauses.append("outcome IN ('blocked', 'output_blocked')")
    if session_id:
        clauses.append("session_id = ?")
        params.append(session_id)
    if query:
        clauses.append(
            "(prompt_excerpt LIKE ? OR response_excerpt LIKE ? OR alert_reason LIKE ? "
            "OR session_id LIKE ? OR model_name LIKE ?)"
        )
        params.extend([f"%{query}%"] * 5)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = _rows(
        f"SELECT {_INTERACTION_COLUMNS} FROM interactions {where} "
        f"ORDER BY timestamp DESC LIMIT ?",
        (*params, limit),
    )
    stages = _stages_by_interaction([row["id"] for row in rows])
    for row in rows:
        info = stages.get(row["id"], {})
        row["stages"] = info.get("stages", [])
        row["detection_errors"] = info.get("errors", [])
    return rows


def _bucket(hours: int) -> timedelta:
    if hours <= 1:
        return timedelta(minutes=5)
    if hours <= 24:
        return timedelta(hours=1)
    return timedelta(days=1)


# --------------------------------------------------------------------------
# Read API
# --------------------------------------------------------------------------


@app.get("/api/overview")
def overview(hours: int = 24, _admin: dict = Depends(require_admin)) -> dict[str, Any]:
    hours = max(1, min(hours, 24 * 30))
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)
    rows = _interactions(since=since, limit=100_000)
    bucket = _bucket(hours)
    epoch = datetime(2000, 1, 1, tzinfo=timezone.utc)
    start = epoch + ((since - epoch) // bucket) * bucket
    buckets: list[dict[str, Any]] = []
    cursor = start
    while cursor <= now:
        buckets.append({"start": cursor.isoformat(), "Low": 0, "Medium": 0, "High": 0})
        cursor += bucket
    for row in rows:
        timestamp = _utc(row["timestamp"])
        if timestamp is None:
            continue
        index = int((timestamp - start) // bucket)
        if 0 <= index < len(buckets) and row["risk_level"] in RISK_LEVELS:
            buckets[index][row["risk_level"]] += 1

    stage_counts: Counter = Counter()
    for row in rows:
        stage_counts.update(row["stages"])
    sessions = database.get_session_summaries()
    active = sum(1 for s in sessions if session_activity_status(s) == "Active")
    tool_calls = _rows(
        "SELECT COUNT(*) AS n FROM tool_events WHERE timestamp >= ?", (since.isoformat(),)
    )[0]["n"]
    durations = sorted(r["duration_ms"] for r in rows if r["duration_ms"] is not None)
    clients = Counter(row["client_label"] or "unknown" for row in rows)
    models = Counter(row["model_name"] or "unknown" for row in rows)
    return {
        "generated_at": now.isoformat(),
        "hours": hours,
        "bucket_minutes": int(bucket.total_seconds() // 60),
        "monitoring": monitoring_status(),
        "kpis": {
            "interactions": len(rows),
            "flagged": sum(1 for r in rows if r["risk_level"] != "Low"),
            "high": sum(1 for r in rows if r["risk_level"] == "High"),
            "blocked": sum(1 for r in rows if r["outcome"] in ("blocked", "output_blocked")),
            "active_sessions": active,
            "tool_calls": tool_calls,
            "median_ms": durations[len(durations) // 2] if durations else None,
        },
        "timeline": buckets,
        "stages": [{"stage": k, "count": v} for k, v in stage_counts.most_common()],
        "clients": [{"name": k, "count": v} for k, v in clients.most_common(5)],
        "models": [{"name": k, "count": v} for k, v in models.most_common(5)],
        "alerts": [r for r in rows if r["risk_level"] != "Low"][:8],
        "policy": database.get_risk_policy(),
    }


@app.get("/api/interactions")
def list_interactions(
    limit: int = 200,
    risk: Optional[str] = None,
    view: Optional[str] = None,
    q: Optional[str] = None,
    session: Optional[str] = None,
    hours: Optional[int] = None,
    _admin: dict = Depends(require_admin),
) -> list[dict[str, Any]]:
    since = datetime.now(timezone.utc) - timedelta(hours=hours) if hours else None
    return _interactions(since, max(1, min(limit, 2000)), risk, view, q, session)


@app.get("/api/interactions/{interaction_id}")
def interaction_detail(interaction_id: str, _admin: dict = Depends(require_admin)) -> dict[str, Any]:
    if not _rows("SELECT 1 FROM interactions WHERE id = ?", (interaction_id,)):
        raise HTTPException(404, "Interaction not found.")
    details = database.get_interaction_details(interaction_id)
    events = []
    for event in details.get("events") or database.get_interaction_events(interaction_id):
        event = dict(event)
        if isinstance(event.get("details"), str):
            try:
                event["details"] = json.loads(event["details"])
            except json.JSONDecodeError:
                pass
        events.append(event)
    details["events"] = events
    details["stages"] = _stages_by_interaction([interaction_id]).get(interaction_id, {})
    return details


@app.get("/api/sessions")
def sessions(_admin: dict = Depends(require_admin)) -> list[dict[str, Any]]:
    summaries = database.get_session_summaries()
    firsts = {
        row["session_id"]: row
        for row in _rows(
            "SELECT session_id, prompt_excerpt, client_label, client_id, model_name, "
            "MIN(timestamp) AS first_at FROM interactions GROUP BY session_id"
        )
    }
    blocked_clients = {c["client_id"] for c in database.get_clients() if c["blocked"]}
    output = []
    for summary in summaries:
        first = firsts.get(summary["session_id"], {})
        if not summary.get("interaction_count"):
            continue
        output.append(
            {
                **summary,
                "status": session_activity_status(summary),
                "blocked": summary.get("access_action") == "blocked",
                "first_prompt": first.get("prompt_excerpt"),
                "client_label": first.get("client_label"),
                "client_id": first.get("client_id"),
                "client_blocked": first.get("client_id") in blocked_clients,
                "model_name": first.get("model_name"),
            }
        )
    return output


@app.get("/api/sessions/{session_id}")
def session_detail(session_id: str, _admin: dict = Depends(require_admin)) -> dict[str, Any]:
    interactions = list(reversed(_interactions(session_id=session_id, limit=1000)))
    if not interactions:
        raise HTTPException(404, "Session not found.")
    summary = next((s for s in sessions(_admin) if s["session_id"] == session_id), None)
    return {
        "summary": summary,
        "interactions": interactions,
        "access_history": database.get_session_access_history(session_id),
    }


@app.get("/api/clients")
def clients(_admin: dict = Depends(require_admin)) -> list[dict[str, Any]]:
    """Every client (device+app, or end user) the gateway has seen, newest first."""
    return database.get_clients()


@app.post("/api/clients/{client_id}/{action}")
def client_action(client_id: str, action: str, admin: dict = Depends(require_write)) -> dict[str, str]:
    """Blocks or unblocks every conversation from one client; recorded in the audit chain."""
    if action not in ("block", "unblock"):
        raise HTTPException(404, "Unknown client action.")
    try:
        database.set_client_blocked(
            client_id, action == "block", changed_by=str(admin.get("display_name", "admin"))
        )
    except ValueError as error:
        raise HTTPException(404, str(error)) from error
    return {"client_id": client_id, "action": action}


@app.get("/api/config")
def config(_admin: dict = Depends(require_admin)) -> dict[str, Any]:
    available, error = ml_injection_status()
    return {
        "policy": database.get_risk_policy(),
        "detection": asdict(database.get_detector_settings()),
        "ml_scanner": {"available": available, "error": error},
        "llama_guard": {"enabled": guard_enabled(), "model": guard_model_name()},
        "policy_history": database.get_policy_history(50),
        "detection_history": database.get_detector_settings_history(50),
    }


@app.get("/api/system")
def system(admin: dict = Depends(require_admin)) -> dict[str, Any]:
    return {
        "database": database.get_database_status(),
        "monitoring": monitoring_status(),
        "admin": admin,
        "gateway_url": GATEWAY_URL,
    }


# --------------------------------------------------------------------------
# Write API
# --------------------------------------------------------------------------


class PolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    Low: str = Field(pattern="^(allow|warn|block)$")
    Medium: str = Field(pattern="^(allow|warn|block)$")
    High: str = Field(pattern="^(allow|warn|block)$")
    note: str = Field(default="SOC console", max_length=120)


class DetectionUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    pattern_detection_enabled: bool
    semantic_detection_enabled: bool
    semantic_similarity_threshold: float = Field(ge=0, le=1)
    multi_turn_detection_enabled: bool
    multi_turn_lookback: int = Field(ge=1, le=10)
    pii_output_risk_level: str = Field(pattern="^(Medium|High)$")
    ml_injection: bool


@app.put("/api/policy")
def update_policy(update: PolicyUpdate, admin: dict = Depends(require_write)) -> dict[str, str]:
    actor = f"{admin.get('display_name', 'admin')}: {update.note}"
    database.save_risk_policy(
        {"Low": update.Low, "Medium": update.Medium, "High": update.High}, changed_by=actor
    )
    return database.get_risk_policy()


@app.put("/api/detection")
def update_detection(update: DetectionUpdate, admin: dict = Depends(require_write)) -> dict[str, Any]:
    settings = replace(database.get_detector_settings(), **update.model_dump())
    database.save_detector_settings(settings, changed_by=str(admin.get("display_name", "admin")))
    return asdict(database.get_detector_settings())


@app.post("/api/sessions/{session_id}/{action}")
def session_action(session_id: str, action: str, admin: dict = Depends(require_write)) -> dict[str, str]:
    actor = str(admin.get("display_name", "admin"))
    if action == "block":
        database.block_session(session_id, changed_by=actor)
    elif action == "unblock":
        database.unblock_session(session_id, changed_by=actor)
    elif action == "end":
        database.end_session(session_id)
    else:
        raise HTTPException(404, "Unknown session action.")
    return {"session_id": session_id, "action": action}


# --------------------------------------------------------------------------
# Exports
# --------------------------------------------------------------------------


@app.get("/api/export")
def export(format: str = "csv", hours: Optional[int] = None, _admin: dict = Depends(require_admin)) -> Response:
    since = datetime.now(timezone.utc) - timedelta(hours=hours) if hours else None
    rows = _interactions(since=since, limit=1_000_000)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    if format == "json":
        return Response(
            json.dumps(rows, indent=2, default=str),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="interactions-{stamp}.json"'},
        )
    buffer = io.StringIO()
    if rows:
        writer = csv.DictWriter(buffer, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        for row in rows:
            writer.writerow({k: ";".join(v) if isinstance(v, list) else v for k, v in row.items()})
    return Response(
        buffer.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="interactions-{stamp}.csv"'},
    )


@app.get("/api/backup")
def backup(_admin: dict = Depends(require_admin)) -> Response:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return Response(
        database.create_database_backup(),
        media_type="application/vnd.sqlite3",
        headers={"Content-Disposition": f'attachment; filename="security_logs-{stamp}.db"'},
    )


# --------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------

_benchmark: dict[str, Any] = {}
CONFIG_LABELS = {
    "A_rules": "A · Rules",
    "B_rules_ml_injection": "B · Rules + ML scanner",
    "C_rules_ml_guard": "C · Rules + ML + Llama Guard",
}


def _results() -> list[dict[str, Any]]:
    path = EVAL_DIR / "results.csv"
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as file:
        rows = list(csv.DictReader(file))
    numeric = {
        "tp", "fp", "fn", "tn", "case_count", "excluded_cases", "error_cases",
        "detection_rate", "precision", "false_positive_rate", "false_negative_rate",
        "median_latency_ms", "p95_latency_ms",
    }
    for row in rows:
        for key in numeric & row.keys():
            try:
                row[key] = float(row[key]) if row[key] != "" else None
            except ValueError:
                row[key] = None
    return rows


@app.get("/api/eval")
def evaluation(_admin: dict = Depends(require_admin)) -> dict[str, Any]:
    results = _results()
    latest: dict[tuple, dict] = {}
    for row in results:
        latest[(row["configuration"], row["split"])] = row
    analysis = {}
    for (configuration, split) in latest:
        details_path = EVAL_DIR / f"details_{configuration}_{split}.jsonl"
        breakdown_path = EVAL_DIR / f"breakdown_{configuration}_{split}.json"
        details = []
        if details_path.exists():
            details = [json.loads(line) for line in details_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        analysis[f"{configuration}|{split}"] = {
            "breakdown": json.loads(breakdown_path.read_text(encoding="utf-8")) if breakdown_path.exists() else None,
            "missed": [d for d in details if d.get("status") == "scored" and d["label"] == 1 and not d["flagged"]][:200],
            "false_alarms": [d for d in details if d.get("status") == "scored" and d["label"] == 0 and d["flagged"]][:200],
        }
    return {
        "labels": CONFIG_LABELS,
        "latest": list(latest.values()),
        "history": results,
        "analysis": analysis,
        "heldout_done": sorted({r["configuration"] for r in results if r["split"] == "heldout"}),
        "running": _benchmark_state(),
    }


def _benchmark_state() -> Optional[dict[str, Any]]:
    process = _benchmark.get("process")
    if process is None:
        return None
    progress = {}
    path = Path(_benchmark["progress_path"])
    if path.exists():
        try:
            progress = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    code = process.poll()
    state = {
        "configuration": _benchmark["configuration"],
        "split": _benchmark["split"],
        "status": "running" if code is None else ("completed" if code == 0 else "failed"),
        **{k: progress.get(k) for k in ("done", "total", "current_case", "error")},
    }
    if code not in (None, 0):
        log = Path(_benchmark["log_path"])
        if log.exists():
            state["log_tail"] = log.read_text(encoding="utf-8", errors="replace").splitlines()[-15:]
    return state


class BenchmarkRequest(BaseModel):
    split: str = Field(pattern="^(dev|heldout)$")
    configuration: str


@app.post("/api/eval/run")
def run_benchmark(request: BenchmarkRequest, _admin: dict = Depends(require_write)) -> dict[str, Any]:
    if request.configuration not in CONFIG_LABELS:
        raise HTTPException(400, "Unknown configuration.")
    state = _benchmark_state()
    if state and state["status"] == "running":
        raise HTTPException(409, "A benchmark is already running.")
    if request.split == "heldout" and any(
        r["split"] == "heldout" and r["configuration"] == request.configuration for r in _results()
    ):
        raise HTTPException(409, "This configuration already has its single heldout result.")
    run_id = uuid.uuid4().hex
    progress_path = Path(tempfile.gettempdir()) / f"guardrail-progress-{run_id}.json"
    log_path = Path(tempfile.gettempdir()) / f"guardrail-benchmark-{run_id}.log"
    environment = dict(os.environ)
    environment["DATABASE_PATH"] = str(EVAL_DIR / "eval.db")
    log_file = log_path.open("w", encoding="utf-8")
    process = subprocess.Popen(
        [sys.executable, "-m", "shieldguard.evaluation.run_benchmark", "--split", request.split,
         "--configuration", request.configuration, "--progress-file", str(progress_path)],
        cwd=PROJECT_ROOT, env=environment, stdout=log_file, stderr=subprocess.STDOUT,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    _benchmark.update(
        process=process, progress_path=str(progress_path), log_path=str(log_path),
        configuration=request.configuration, split=request.split,
    )
    return {"status": "started"}


# --------------------------------------------------------------------------
# Live updates
# --------------------------------------------------------------------------


def _change_marker() -> str:
    row = _rows(
        "SELECT (SELECT COUNT(*) FROM interactions) AS n, "
        "(SELECT MAX(sequence) FROM audit_chain) AS seq"
    )[0]
    return f"{row['n']}:{row['seq']}"


@app.get("/api/pulse")
def pulse(_admin: dict = Depends(require_admin)) -> dict[str, str]:
    """Short request the console polls every ~2 s: a change marker plus gateway state.

    Replaces a long-lived Server-Sent Events stream: browsers allow only ~6 open
    connections per host, so one permanent stream per tab could exhaust them and
    leave every other request queued.
    """
    return {"marker": _change_marker(), "monitoring": monitoring_status()["state"]}


@app.get("/_stcore/health", include_in_schema=False)
def health() -> JSONResponse:
    """Kept at Streamlit's path so existing launch checks keep working."""
    return JSONResponse({"status": "ok"})


@app.on_event("startup")
def _startup() -> None:
    database.init_db()
    # The availability check imports torch/transformers (several seconds); do it
    # in the background so the first page load is not blocked.
    threading.Thread(target=ml_injection_status, daemon=True).start()


@app.middleware("http")
async def revalidate_assets(request: Request, call_next):
    """Browsers revalidate UI assets so an updated console is never stale."""
    response = await call_next(request)
    if request.url.path.startswith("/assets/"):
        response.headers["Cache-Control"] = "no-cache"
    return response


app.mount("/assets", StaticFiles(directory=STATIC_DIR), name="assets")


@app.get("/{path:path}", include_in_schema=False)
def index(path: str) -> Response:
    """Serves the console shell with asset URLs versioned by file modification time."""
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    for asset in ("styles.css", "app.js"):
        version = int((STATIC_DIR / asset).stat().st_mtime)
        html = html.replace(f"/assets/{asset}", f"/assets/{asset}?v={version}")
    return Response(html, media_type="text/html", headers={"Cache-Control": "no-cache"})
