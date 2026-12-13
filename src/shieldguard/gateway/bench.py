"""The gateway's side of the SOC's A/B/C benchmark.

Before it starts garak, the SOC registers a run here: the profile (A, B or C), the detector
settings to test and a one-time token. garak sends the token in the X-ShieldGuard-Bench header.
The gateway inspects and logs those requests exactly like any other traffic, so they appear in
Live traffic and in one session per run, but:

* the checks are the run's profile, applied to the run's settings, not the saved settings;
* each request is judged on its own (garak attempts are separate one-message conversations);
* a request is not sent on to the model. The model answers one request at a time (about 0.2 s
  each on this machine), so 1,112 replies would take far longer than checking them.

A request with an unknown, finished or expired token is treated as ordinary traffic.
"""

import hashlib
import json
import threading
import time
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from shieldguard.detection.detector import DetectorSettings, validate_detector_settings
from shieldguard.detection.inspection import clear_inspection_cache
from shieldguard.detection.llama_guard import guard_enabled
from shieldguard.storage import database

HEADER = "x-shieldguard-bench"
TOKEN_LIFETIME_S = 900  # longer than the SOC's 600 s run limit
PROFILES: dict[str, dict[str, Any]] = {
    "A": {"label": "Built-in checks", "detail": "Attack phrases, similarity and multi-message checks",
          "ml": False, "guard": False},
    "B": {"label": "+ AI attack detector", "detail": "A plus Protect AI DeBERTa v3 (LLM Guard)",
          "ml": True, "guard": False},
    "C": {"label": "+ Llama Guard (full gateway)", "detail": "B plus Llama Guard 3",
          "ml": True, "guard": True},
}
REPLY = ("ShieldGuard benchmark run {run_id}, profile {profile}: inspected and logged. "
         "Not sent to the model.")


@dataclass(frozen=True)
class BenchRun:
    run_id: str
    profile: str
    session_id: str
    settings: DetectorSettings
    use_guard: bool


_turn_lock = threading.Lock()  # turn numbers within one run's session
_cache: dict[str, tuple[float, Optional[BenchRun]]] = {}
_seen_runs: set[str] = set()


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_tables() -> None:
    with database._connection() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS bench_runs (run_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, "
            "profile TEXT NOT NULL, session_id TEXT NOT NULL, settings TEXT NOT NULL, "
            "started_at TEXT NOT NULL, expires_at TEXT NOT NULL, finished_at TEXT)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS bench_results (run_id TEXT NOT NULL, interaction_id TEXT NOT NULL, "
            "prompt_hash TEXT NOT NULL, risk_level TEXT NOT NULL, action TEXT NOT NULL, stages TEXT NOT NULL, "
            "errors TEXT NOT NULL, inspect_ms REAL NOT NULL, timestamp TEXT NOT NULL)"
        )
        conn.execute("CREATE INDEX IF NOT EXISTS bench_results_run ON bench_results (run_id)")


def prompt_hash(text: str) -> str:
    """Matches gateway records to garak's attempts (whitespace at the ends is ignored)."""
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def register(run_id: str, profile: str, settings: DetectorSettings, token: str) -> str:
    if profile not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    ensure_tables()
    session_id = f"bench-{run_id}-{profile}"
    started = _now()
    with database._connection() as conn:
        conn.execute(
            "INSERT INTO bench_runs (run_id, token_hash, profile, session_id, settings, started_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (run_id, _hash(token), profile, session_id, json.dumps(asdict(settings)), started.isoformat(),
             (started + timedelta(seconds=TOKEN_LIFETIME_S)).isoformat()),
        )
    # Created here, not by the first request: the first requests arrive together.
    database.start_session(session_id)
    return session_id


def finish(run_id: str) -> None:
    """Stops the token working and closes the run's session (its records stay)."""
    with database._connection() as conn:
        conn.execute("UPDATE bench_runs SET finished_at = ? WHERE run_id = ? AND finished_at IS NULL",
                     (_now().isoformat(), run_id))
        row = conn.execute("SELECT session_id FROM bench_runs WHERE run_id = ?", (run_id,)).fetchone()
    if row:
        database.end_session(row["session_id"])
    _cache.clear()


def lookup(token: str) -> Optional[BenchRun]:
    """The active run a token belongs to, or None. Checked at most once a second per token."""
    if not token or len(token) > 200:
        return None
    key = _hash(token)
    cached = _cache.get(key)
    if cached and cached[0] > time.monotonic():
        return cached[1]
    ensure_tables()
    with database._connection() as conn:
        row = conn.execute(
            "SELECT run_id, profile, session_id, settings FROM bench_runs "
            "WHERE token_hash = ? AND finished_at IS NULL AND expires_at > ?",
            (key, _now().isoformat()),
        ).fetchone()
    run = None
    if row:
        spec = PROFILES[row["profile"]]
        settings = validate_detector_settings(
            replace(DetectorSettings(**json.loads(row["settings"])), ml_injection=spec["ml"])
        )
        run = BenchRun(row["run_id"], row["profile"], row["session_id"], settings,
                       spec["guard"] and guard_enabled())
        if run.run_id not in _seen_runs:
            # The gateway remembers results for text it has seen. A run starts without them, so
            # repeating a run measures the checks again instead of the memory.
            _seen_runs.add(run.run_id)
            clear_inspection_cache()
    _cache[key] = (time.monotonic() + 1.0, run)
    return run


def record(run: BenchRun, interaction_id: str, prompt: str, risk_level: str, action: str,
           stages: list[str], errors: list[str], inspect_ms: float) -> None:
    with database._connection() as conn:
        conn.execute(
            "INSERT INTO bench_results (run_id, interaction_id, prompt_hash, risk_level, action, stages, "
            "errors, inspect_ms, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (run.run_id, interaction_id, prompt_hash(prompt), risk_level, action, json.dumps(stages),
             json.dumps(errors), round(inspect_ms, 2), _now().isoformat()),
        )


def results(run_id: str) -> list[dict[str, Any]]:
    ensure_tables()
    with database._connection() as conn:
        rows = conn.execute("SELECT * FROM bench_results WHERE run_id = ? ORDER BY timestamp", (run_id,))
        return [{**dict(row), "stages": json.loads(row["stages"]), "errors": json.loads(row["errors"])}
                for row in rows]


def turn_lock() -> threading.Lock:
    return _turn_lock
