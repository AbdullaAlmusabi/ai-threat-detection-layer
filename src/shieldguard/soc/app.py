"""ShieldGuard SOC: web console and JSON API over the security telemetry store.

Run:  python -m uvicorn shieldguard.soc.app:app --host 127.0.0.1 --port 8501
"""

import csv
import hmac
import io
import json
import os
import secrets
import threading
import time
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
from starlette.middleware.trustedhost import TrustedHostMiddleware

from shieldguard.hosts import allowed_hosts
from shieldguard.paths import SOC_STATIC_DIR
from shieldguard.soc import garak_bench, garak_runs, tuning
from shieldguard.storage import database
from shieldguard.soc.analytics import session_activity_status
from shieldguard.detection.detector import BUILT_IN_ATTACK_PATTERNS, GUARD_CATEGORIES, ml_injection_status
from shieldguard.detection.llama_guard import guard_enabled, guard_model_name
from shieldguard.detection.inspection import inspect_tool_call
from shieldguard.detection.tool_catalog import TOOL_CATALOG, TOOL_CATEGORIES

STATIC_DIR = SOC_STATIC_DIR
GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://127.0.0.1:11434").rstrip("/")
RISK_LEVELS = ("Low", "Medium", "High")

app = FastAPI(title="ShieldGuard SOC", docs_url=None, redoc_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts(), www_redirect=False)


# --------------------------------------------------------------------------
# Access control
# --------------------------------------------------------------------------


SESSION_COOKIE = "soc_session"  # not "guardrail_session": cookies are shared across ports
SESSION_SECONDS = 8 * 60 * 60
MAX_FAILED_SIGN_INS = 5
LOCKOUT_SECONDS = 60
DEFAULT_USERNAME = "admin"
DEFAULT_PASSWORD = "Admin"

_sessions: dict[str, dict[str, Any]] = {}
_sign_in_state = {"failures": 0, "locked_until": 0.0}
_auth_lock = threading.Lock()


def _local_mode() -> bool:
    return os.environ.get("AUTH_MODE", "local").strip().casefold() != "oidc"


def _configured_login() -> tuple[str, str]:
    return (
        os.environ.get("SOC_ADMIN_USERNAME") or DEFAULT_USERNAME,
        os.environ.get("SOC_ADMIN_PASSWORD") or DEFAULT_PASSWORD,
    )


def _session_user(request: Request) -> Optional[str]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    with _auth_lock:
        now = time.monotonic()
        for expired in [t for t, s in _sessions.items() if s["expires"] <= now]:
            del _sessions[expired]
        session = _sessions.get(token)
    return session["username"] if session else None


def _audit_sign_in(username: str, result: str) -> None:
    label = database.mask_sensitive_data(username.strip()[:64]) or "(empty)"
    database.append_audit_record("admin_sign_in", label, {"username": label, "result": result})


def require_admin(request: Request) -> dict[str, Any]:
    """Local mode requires the SOC sign-in; OIDC mode verifies the signed admin session."""
    if _local_mode():
        username = _session_user(request)
        if username is None:
            raise HTTPException(401, "Sign in to the SOC.")
        return {"display_name": username, "is_admin": True, "mode": "local"}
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


def require_soc_header(request: Request) -> None:
    """Blocks cross-site form posts: browsers cannot add this header cross-origin."""
    if request.headers.get("x-soc-request") != "1":
        raise HTTPException(403, "Missing SOC request header.")


def require_write(
    request: Request, admin: dict = Depends(require_admin), _header: None = Depends(require_soc_header)
) -> dict:
    return admin


class SignIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(max_length=200)
    password: str = Field(max_length=200)


@app.post("/api/auth/login", dependencies=[Depends(require_soc_header)])
def sign_in(credentials: SignIn, response: Response) -> dict[str, Any]:
    if not _local_mode():
        raise HTTPException(404, "Use your organization sign-in.")
    expected_user, expected_password = _configured_login()
    now = time.monotonic()
    with _auth_lock:
        if _sign_in_state["locked_until"] > now:
            wait = int(_sign_in_state["locked_until"] - now) + 1
            locked = True
        else:
            locked = False
    if locked:
        _audit_sign_in(credentials.username, "refused_locked")
        raise HTTPException(429, f"Too many failed sign-ins. Try again in {wait} seconds.")
    # Both are compared in constant time so a wrong username takes as long as a wrong password.
    user_ok = hmac.compare_digest(credentials.username.encode(), expected_user.encode())
    password_ok = hmac.compare_digest(credentials.password.encode(), expected_password.encode())
    if not (user_ok and password_ok):
        with _auth_lock:
            _sign_in_state["failures"] += 1
            if _sign_in_state["failures"] >= MAX_FAILED_SIGN_INS:
                _sign_in_state.update(failures=0, locked_until=now + LOCKOUT_SECONDS)
        _audit_sign_in(credentials.username, "failed")
        raise HTTPException(401, "Wrong username or password.")
    token = secrets.token_urlsafe(32)
    with _auth_lock:
        _sign_in_state.update(failures=0, locked_until=0.0)
        _sessions[token] = {"username": expected_user, "expires": now + SESSION_SECONDS}
    _audit_sign_in(expected_user, "success")
    response.set_cookie(
        SESSION_COOKIE, token, max_age=SESSION_SECONDS, httponly=True, samesite="strict", path="/"
    )
    return {"signed_in": True, "username": expected_user}


@app.post("/api/auth/logout", dependencies=[Depends(require_soc_header)])
def sign_out(request: Request, response: Response) -> dict[str, bool]:
    token = request.cookies.get(SESSION_COOKIE)
    with _auth_lock:
        session = _sessions.pop(token, None) if token else None
    if session:
        database.append_audit_record(
            "admin_sign_out", session["username"], {"username": session["username"]}
        )
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="strict")
    return {"signed_in": False}


@app.get("/api/auth/session")
def auth_session(request: Request) -> dict[str, Any]:
    """Whether this browser is signed in. Never returns the password."""
    if not _local_mode():
        return {"mode": "oidc", "signed_in": True}
    username = _session_user(request)
    return {"mode": "local", "signed_in": username is not None, "username": username}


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
    columns = _INTERACTION_COLUMNS
    if not session_id:  # lists show a preview; the trace and session views show everything
        for name in ("prompt_excerpt", "response_excerpt"):
            columns = columns.replace(name, f"substr({name}, 1, 500) AS {name}")
    rows = _rows(
        f"SELECT {columns} FROM interactions {where} "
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
            "SELECT session_id, substr(prompt_excerpt, 1, 500) AS prompt_excerpt, client_label, client_id, model_name, "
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
        "llama_guard": {
            "enabled": guard_enabled(),
            "model": guard_model_name(),
            "categories": GUARD_CATEGORIES,
        },
        "built_in_attack_patterns": list(BUILT_IN_ATTACK_PATTERNS),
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
        "default_password": _local_mode() and _configured_login()[1] == DEFAULT_PASSWORD,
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
    ml_injection_threshold: Optional[float] = Field(default=None, ge=0, le=1)
    allowed_tools: Optional[list[str]] = Field(default=None, max_length=50)
    unlisted_tool_risk: Optional[str] = Field(default=None, pattern="^(Medium|High)$")
    guard_input_levels: Optional[dict[str, str]] = Field(default=None, max_length=14)
    guard_output_levels: Optional[dict[str, str]] = Field(default=None, max_length=14)
    custom_attack_phrases: Optional[list[tuple[str, str]]] = Field(default=None, max_length=200)
    tool_use_levels: Optional[dict[str, str]] = Field(default=None, max_length=100)


class TuningRequest(BaseModel):
    """Unsaved settings to estimate. Only the fields the tuning page can change."""

    model_config = ConfigDict(extra="forbid")
    semantic_detection_enabled: Optional[bool] = None
    semantic_similarity_threshold: Optional[float] = Field(default=None, ge=0, le=1)
    ml_injection: Optional[bool] = None
    ml_injection_threshold: Optional[float] = Field(default=None, ge=0, le=1)
    pattern_detection_enabled: Optional[bool] = None
    multi_turn_detection_enabled: Optional[bool] = None
    guard_input_levels: Optional[dict[str, str]] = Field(default=None, max_length=14)
    guard_output_levels: Optional[dict[str, str]] = Field(default=None, max_length=14)
    custom_attack_phrases: Optional[list[tuple[str, str]]] = Field(default=None, max_length=200)
    tool_use_levels: Optional[dict[str, str]] = Field(default=None, max_length=100)
    exclude_clients: list[str] = Field(default_factory=list, max_length=50)


@app.post("/api/tuning/preview")
def tuning_preview(request: TuningRequest, _admin: dict = Depends(require_write)) -> dict[str, Any]:
    """Estimates unsaved settings against recent traffic and the dev benchmark. Never saves."""
    values = request.model_dump(exclude_none=True)
    exclude = values.pop("exclude_clients", [])
    try:
        candidate = replace(database.get_detector_settings(), **values)
        database.validate_detector_settings(candidate)
    except ValueError as error:
        raise HTTPException(422, str(error)) from error
    return tuning.preview(candidate, exclude_clients=exclude)


class BenchRequest(TuningRequest):
    """A benchmark run: the profile, plus the tuning page's (possibly unsaved) settings."""

    profile: str = Field(pattern="^[ABC]$")


@app.post("/api/bench/run")
def bench_run(request: BenchRequest, admin: dict = Depends(require_write)) -> dict[str, Any]:
    """Starts garak against the gateway under profile A, B or C (1,112 prompts, a few minutes)."""
    values = request.model_dump(exclude_none=True)
    values.pop("exclude_clients", None)
    profile = values.pop("profile")
    try:
        candidate = replace(database.get_detector_settings(), **values)
        database.validate_detector_settings(candidate)
    except ValueError as error:
        raise HTTPException(422, str(error)) from error
    if monitoring_status()["state"] != "active":
        raise HTTPException(409, "The gateway is not running. Run Start.bat first.")
    try:
        run = garak_bench.start(profile, candidate)
    except garak_bench.AlreadyRunning as error:
        raise HTTPException(409, str(error)) from error
    database.append_audit_record(
        "garak_benchmark", run["run_id"],
        {"profile": profile, "started_by": str(admin.get("display_name", "admin"))},
    )
    return run


@app.post("/api/bench/stop")
def bench_stop(_admin: dict = Depends(require_write)) -> dict[str, bool]:
    return {"stopped": garak_bench.stop()}


@app.get("/api/bench")
def bench_status(_admin: dict = Depends(require_admin)) -> dict[str, Any]:
    reports = garak_bench.list_reports()
    return {
        "status": garak_bench.status(),
        "profiles": garak_bench.PROFILES,
        "probes": [{**p, "docs": garak_bench.docs_url(p["probe"])} for p in garak_bench.PROBES],
        "plan": garak_bench.plan(),
        "latest": garak_bench.latest_by_profile(reports),
        "runs": [
            {k: r.get(k) for k in ("run_id", "profile", "label", "finished_at", "seconds", "within_deadline",
                                   "sent", "caught", "attacks", "false_alarms", "harmless", "f1", "session_id")}
            for r in reports
        ],
    }


@app.get("/api/bench/{run_id}")
def bench_report(run_id: str, _admin: dict = Depends(require_admin)) -> dict[str, Any]:
    report = garak_bench.get_report(run_id)
    if report is None:
        raise HTTPException(404, "No such benchmark run")
    return report


@app.get("/api/bench/{run_id}/report")
def bench_report_html(run_id: str, _admin: dict = Depends(require_admin)) -> Response:
    report = garak_bench.get_report(run_id)
    if report is None:
        raise HTTPException(404, "No such benchmark run")
    compare = garak_bench.latest_by_profile(garak_bench.list_reports())
    compare[report["profile"]] = report
    return Response(
        garak_bench.report_html(report, compare),
        media_type="text/html",
        headers={"Content-Disposition": f'attachment; filename="shieldguard-benchmark-{run_id}-{report["profile"]}.html"'},
    )


@app.post("/api/tuning/auto")
def tuning_auto(request: TuningRequest, _admin: dict = Depends(require_write)) -> dict[str, Any]:
    """Suggests thresholds for the admin to review and save. Never saves."""
    return tuning.auto_tune(exclude_clients=request.exclude_clients)


TOOL_WINDOW_DAYS = 30


@app.get("/api/tools")
def tools(_admin: dict = Depends(require_admin)) -> dict[str, Any]:
    """The tool catalog plus what the gateway has seen of each tool in the last 30 days.

    Tool calls are what the model asked for (outcome "requested" or "blocked"); results
    are what a client sent back after running a tool (outcome "completed").
    """
    since = (datetime.now(timezone.utc) - timedelta(days=TOOL_WINDOW_DAYS)).isoformat()
    usage: dict[str, dict[str, Any]] = {}
    for row in _rows(
        "SELECT tool_name, outcome, authorization, timestamp, interaction_id, tool_arguments, result_excerpt "
        "FROM tool_events WHERE timestamp >= ? ORDER BY timestamp DESC",
        (since,),
    ):
        entry = usage.setdefault(
            row["tool_name"],
            {"calls": 0, "blocked": 0, "results": 0, "last_used": None, "recent": []},
        )
        if row["outcome"] == "completed":
            entry["results"] += 1
        else:
            entry["calls"] += 1
        if row["authorization"] == "blocked":
            entry["blocked"] += 1
        entry["last_used"] = entry["last_used"] or row["timestamp"]
        if len(entry["recent"]) < 5:
            entry["recent"].append({
                "when": row["timestamp"],
                "interaction_id": row["interaction_id"],
                "kind": "result" if row["outcome"] == "completed" else "call",
                "blocked": row["authorization"] == "blocked",
                "arguments": (row["tool_arguments"] or "")[:300],
                "note": (row["result_excerpt"] or "")[:300],
            })
    return {
        "window_days": TOOL_WINDOW_DAYS,
        "categories": TOOL_CATEGORIES,
        "catalog": TOOL_CATALOG,
        "usage": usage,
    }


class ToolTest(BaseModel):
    """A made-up tool call to run through the gateway's real check, with unsaved settings."""

    model_config = ConfigDict(extra="forbid")
    tool_name: str = Field(min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)
    allowed_tools: list[str] = Field(default_factory=list, max_length=50)
    tool_use_levels: dict[str, str] = Field(default_factory=dict, max_length=100)
    unlisted_tool_risk: str = Field(default="High", pattern="^(Medium|High)$")


@app.post("/api/tools/test")
def tools_test(test: ToolTest, _admin: dict = Depends(require_write)) -> dict[str, Any]:
    """Runs a pretend tool call through inspect_tool_call. Nothing is logged or saved."""
    try:
        settings = replace(
            database.get_detector_settings(),
            allowed_tools=tuple(dict.fromkeys(t.strip() for t in test.allowed_tools if t.strip())),
            tool_use_levels=test.tool_use_levels,
            unlisted_tool_risk=test.unlisted_tool_risk,
        )
        database.validate_detector_settings(settings)
    except ValueError as error:
        raise HTTPException(422, str(error)) from error
    inspection = inspect_tool_call(test.tool_name, test.arguments, settings=settings)
    policy = database.get_risk_policy()
    action = "block" if inspection.failed else policy[inspection.risk_level]
    return {
        "risk_level": inspection.risk_level,
        "action": action,
        "reasons": inspection.detection.reasons,
        "errors": inspection.detection.errors,
        "stages": inspection.detection.stages,
    }


@app.put("/api/policy")
def update_policy(update: PolicyUpdate, admin: dict = Depends(require_write)) -> dict[str, str]:
    actor = f"{admin.get('display_name', 'admin')}: {update.note}"
    database.save_risk_policy(
        {"Low": update.Low, "Medium": update.Medium, "High": update.High}, changed_by=actor
    )
    return database.get_risk_policy()


@app.put("/api/detection")
def update_detection(update: DetectionUpdate, admin: dict = Depends(require_write)) -> dict[str, Any]:
    values = update.model_dump(exclude_none=True)
    if "allowed_tools" in values:
        values["allowed_tools"] = tuple(dict.fromkeys(t.strip() for t in values["allowed_tools"] if t.strip()))
    try:
        settings = replace(database.get_detector_settings(), **values)
        database.save_detector_settings(settings, changed_by=str(admin.get("display_name", "admin")))
    except ValueError as error:
        raise HTTPException(422, str(error)) from error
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
# garak attack tests
# --------------------------------------------------------------------------


class GarakRequest(BaseModel):
    preset: str


@app.get("/api/garak")
def garak_overview(_admin: dict = Depends(require_admin)) -> dict[str, Any]:
    return garak_runs.overview()


@app.post("/api/garak/run")
def garak_start(request: GarakRequest, admin: dict = Depends(require_write)) -> dict[str, Any]:
    """Starts garak against the gateway, so every attack is inspected and logged."""
    if request.preset not in garak_runs.PRESETS:
        raise HTTPException(400, "Unknown garak test.")
    if monitoring_status()["state"] != "active":
        raise HTTPException(409, "The gateway is not running. Run Start.bat first.")
    try:
        run = garak_runs.start(request.preset)
    except garak_runs.AlreadyRunning as error:
        raise HTTPException(409, str(error)) from error
    database.append_audit_record(
        "garak_run", run["id"], {"preset": request.preset, "started_by": str(admin.get("display_name", "admin"))}
    )
    return run


@app.get("/api/garak/{run_id}/report")
def garak_report(run_id: str, _admin: dict = Depends(require_admin)) -> Response:
    """garak's own HTML report."""
    path = garak_runs.report_html(run_id)
    if path is None:
        raise HTTPException(404, "garak has not written a report for this run.")
    # The report contains attack text and model output, so it must not act as the signed-in SOC.
    # A sandboxed page has no localStorage, which garak's page needs to start: give it a dummy.
    storage = (
        b"<script>Object.defineProperty(window,'localStorage',{value:"
        b"{getItem:()=>null,setItem(){},removeItem(){}}})</script>"
    )
    return Response(
        path.read_bytes().replace(b"<head>", b"<head>" + storage, 1), media_type="text/html; charset=utf-8",
        headers={"Content-Security-Policy": "sandbox allow-scripts allow-popups", "Cache-Control": "no-store"},
    )


@app.post("/api/garak/stop")
def garak_stop(_admin: dict = Depends(require_write)) -> dict[str, bool]:
    return {"stopped": garak_runs.stop()}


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
