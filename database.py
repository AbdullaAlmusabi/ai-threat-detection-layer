"""
database.py - Secure SQLite persistence manager for interaction logging and alerts.
"""

import json
import sqlite3
import logging
import tempfile
import uuid
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Generator, Mapping, Optional

from detector import mask_sensitive_data

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

DB_FOLDER = Path(__file__).resolve().parent / "database"
DB_NAME = str(DB_FOLDER / "security_logs.db")
RISK_LEVELS = ("Low", "Medium", "High")
POLICY_ACTIONS = ("allow", "warn", "block")
DEFAULT_RISK_POLICY = {risk_level: "warn" for risk_level in RISK_LEVELS}


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_NAME)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def _connection() -> Generator[sqlite3.Connection, None, None]:
    connection = _connect()
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()

def init_db() -> None:
    """Creates telemetry tables and migrates older interaction schemas."""
    Path(DB_NAME).parent.mkdir(parents=True, exist_ok=True)
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = _connect()
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS interactions (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                prompt_excerpt TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                alert_reason TEXT NOT NULL,
                tool_name TEXT,
                tool_arguments TEXT,
                session_id TEXT NOT NULL DEFAULT 'legacy',
                policy_action TEXT NOT NULL DEFAULT 'warn',
                outcome TEXT NOT NULL DEFAULT 'recorded'
            )
        ''')
        columns = {
            row["name"] for row in cursor.execute("PRAGMA table_info(interactions)")
        }
        migrations = {
            "session_id": "TEXT NOT NULL DEFAULT 'legacy'",
            "tool_name": "TEXT",
            "tool_arguments": "TEXT",
            "policy_action": "TEXT NOT NULL DEFAULT 'warn'",
            "outcome": "TEXT NOT NULL DEFAULT 'recorded'",
            "duration_ms": "REAL",
            "error_type": "TEXT",
            "error_message": "TEXT",
            "response_excerpt": "TEXT",
            "model_name": "TEXT",
        }
        for column, definition in migrations.items():
            if column not in columns:
                cursor.execute(
                    f"ALTER TABLE interactions ADD COLUMN {column} {definition}"
                )

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                started_at TEXT NOT NULL,
                last_activity_at TEXT NOT NULL,
                ended_at TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS tool_events (
                event_id TEXT PRIMARY KEY,
                interaction_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                tool_arguments TEXT NOT NULL,
                authorization TEXT NOT NULL,
                FOREIGN KEY(interaction_id) REFERENCES interactions(id),
                FOREIGN KEY(session_id) REFERENCES sessions(session_id)
            )
        """)
        tool_event_columns = {
            row["name"] for row in cursor.execute("PRAGMA table_info(tool_events)")
        }
        tool_event_migrations = {
            "duration_ms": "REAL",
            "outcome": "TEXT NOT NULL DEFAULT 'authorized'",
            "error_type": "TEXT",
            "error_message": "TEXT",
            "result_excerpt": "TEXT",
        }
        for column, definition in tool_event_migrations.items():
            if column not in tool_event_columns:
                cursor.execute(
                    f"ALTER TABLE tool_events ADD COLUMN {column} {definition}"
                )
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS model_events (
                event_id TEXT PRIMARY KEY,
                interaction_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                model_name TEXT NOT NULL,
                outcome TEXT NOT NULL,
                duration_ms REAL NOT NULL,
                error_type TEXT,
                error_message TEXT,
                response_excerpt TEXT,
                FOREIGN KEY(interaction_id) REFERENCES interactions(id)
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS policy_events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                changed_by TEXT NOT NULL,
                previous_policy TEXT NOT NULL,
                new_policy TEXT NOT NULL
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS interaction_events (
                event_id TEXT PRIMARY KEY,
                interaction_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                details TEXT,
                FOREIGN KEY(interaction_id) REFERENCES interactions(id)
            )
        """)
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_interactions_session_time "
            "ON interactions(session_id, timestamp)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_tool_events_interaction "
            "ON tool_events(interaction_id)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_model_events_interaction "
            "ON model_events(interaction_id)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_interaction_events_interaction "
            "ON interaction_events(interaction_id)"
        )
        cursor.execute("""
            INSERT OR IGNORE INTO sessions
                (session_id, started_at, last_activity_at)
            SELECT session_id, MIN(timestamp), MAX(timestamp)
            FROM interactions
            GROUP BY session_id
        """)
        for risk_level, action in DEFAULT_RISK_POLICY.items():
            cursor.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                (f"risk_action.{risk_level}", action),
            )
        conn.commit()
    except sqlite3.Error:
        logger.exception("Database initialization failed")
        raise
    finally:
        if conn is not None:
            conn.close()


def start_session(session_id: str) -> None:
    """Creates a session record once without resetting an existing lifecycle."""
    if not session_id.strip():
        raise ValueError("session_id must not be empty")
    now = _utc_now()
    with _connection() as conn:
        existing = conn.execute(
            "SELECT ended_at FROM sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        if existing and existing["ended_at"] is not None:
            raise ValueError(f"Session is already closed: {session_id}")
        conn.execute(
            "INSERT OR IGNORE INTO sessions "
            "(session_id, started_at, last_activity_at) VALUES (?, ?, ?)",
            (session_id, now, now),
        )


def end_session(session_id: str) -> None:
    """Marks a session as ended without changing its interaction records."""
    with _connection() as conn:
        conn.execute(
            "UPDATE sessions SET ended_at = ? "
            "WHERE session_id = ? AND ended_at IS NULL",
            (_utc_now(), session_id),
        )


def log_interaction(
    interaction_id: str,
    session_id: str,
    prompt_excerpt: str,
    risk_level: str,
    reason: str,
    tool_name: Optional[str] = None,
    tool_arguments: Optional[Any] = None,
    policy_action: str = "warn",
    outcome: str = "processing",
    model_name: Optional[str] = None,
) -> None:
    """Creates an interaction record and its initial audit event."""
    if risk_level not in RISK_LEVELS:
        raise ValueError(f"Unknown risk level: {risk_level}")
    if policy_action not in POLICY_ACTIONS:
        raise ValueError(f"Unknown policy action: {policy_action}")
    serialized_args = (
        json.dumps(tool_arguments, sort_keys=True, default=str)
        if isinstance(tool_arguments, (dict, list))
        else str(tool_arguments) if tool_arguments is not None else None
    )
    now = _utc_now()
    try:
        with _connection() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO sessions "
                "(session_id, started_at, last_activity_at) VALUES (?, ?, ?)",
                (session_id, now, now),
            )
            conn.execute(
                "UPDATE sessions SET last_activity_at = ? WHERE session_id = ?",
                (now, session_id),
            )
            conn.execute("""
                INSERT INTO interactions
                    (id, session_id, timestamp, prompt_excerpt, risk_level,
                     alert_reason, tool_name, tool_arguments, policy_action, outcome,
                     model_name)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                interaction_id,
                session_id,
                now,
                mask_sensitive_data(prompt_excerpt),
                risk_level,
                mask_sensitive_data(reason),
                tool_name,
                mask_sensitive_data(serialized_args) if serialized_args else None,
                policy_action,
                outcome,
                model_name,
            ))
            conn.execute(
                "INSERT INTO interaction_events "
                "(event_id, interaction_id, timestamp, event_type, details) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    uuid.uuid4().hex,
                    interaction_id,
                    now,
                    "inspected",
                    json.dumps(
                        {"risk_level": risk_level, "policy_action": policy_action}
                    ),
                ),
            )
    except sqlite3.Error:
        logger.exception("Failed to write interaction log %s", interaction_id)
        raise


def complete_interaction(
    interaction_id: str,
    outcome: str,
    duration_ms: float,
    *,
    error_type: Optional[str] = None,
    error_message: Optional[str] = None,
    response_excerpt: Optional[str] = None,
) -> None:
    """Stores the terminal outcome and appends a lifecycle event."""
    if duration_ms < 0:
        raise ValueError("duration_ms must not be negative")
    now = _utc_now()
    details = {
        "duration_ms": round(duration_ms, 3),
        "error_type": error_type,
    }
    with _connection() as conn:
        cursor = conn.execute(
            """
            UPDATE interactions
            SET outcome = ?, duration_ms = ?, error_type = ?, error_message = ?,
                response_excerpt = ?
            WHERE id = ?
            """,
            (
                outcome,
                round(duration_ms, 3),
                error_type,
                mask_sensitive_data(error_message) if error_message else None,
                mask_sensitive_data(response_excerpt) if response_excerpt else None,
                interaction_id,
            ),
        )
        if cursor.rowcount != 1:
            raise ValueError(f"Unknown interaction ID: {interaction_id}")
        conn.execute(
            "INSERT INTO interaction_events "
            "(event_id, interaction_id, timestamp, event_type, details) "
            "VALUES (?, ?, ?, ?, ?)",
            (uuid.uuid4().hex, interaction_id, now, outcome, json.dumps(details)),
        )


def log_tool_event(
    interaction_id: str,
    session_id: str,
    tool_name: str,
    tool_arguments: Mapping[str, Any],
    authorization: str,
    outcome: str = "completed",
    duration_ms: float = 0,
    *,
    error_type: Optional[str] = None,
    error_message: Optional[str] = None,
    result_excerpt: Optional[str] = None,
) -> None:
    """Persists a redacted tool execution result or authorization decision."""
    if authorization not in ("authorized", "blocked"):
        raise ValueError(f"Unknown tool authorization outcome: {authorization}")
    if outcome not in ("completed", "blocked", "failed"):
        raise ValueError(f"Unknown tool execution outcome: {outcome}")
    with _connection() as conn:
        conn.execute("""
            INSERT INTO tool_events
                (event_id, interaction_id, session_id, timestamp, tool_name,
                 tool_arguments, authorization, outcome, duration_ms, error_type,
                 error_message, result_excerpt)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            uuid.uuid4().hex,
            interaction_id,
            session_id,
            _utc_now(),
            tool_name,
            mask_sensitive_data(json.dumps(tool_arguments, sort_keys=True, default=str)),
            authorization,
            outcome,
            round(duration_ms, 3),
            error_type,
            mask_sensitive_data(error_message) if error_message else None,
            mask_sensitive_data(result_excerpt) if result_excerpt else None,
        ))


def log_model_event(
    interaction_id: str,
    model_name: str,
    outcome: str,
    duration_ms: float,
    *,
    error_type: Optional[str] = None,
    error_message: Optional[str] = None,
    response_excerpt: Optional[str] = None,
) -> None:
    """Records a model-provider call outcome and sanitized response excerpt."""
    if outcome not in ("completed", "failed"):
        raise ValueError(f"Unknown model call outcome: {outcome}")
    if duration_ms < 0:
        raise ValueError("duration_ms must not be negative")
    with _connection() as conn:
        conn.execute("""
            INSERT INTO model_events
                (event_id, interaction_id, timestamp, model_name, outcome,
                 duration_ms, error_type, error_message, response_excerpt)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            uuid.uuid4().hex,
            interaction_id,
            _utc_now(),
            model_name,
            outcome,
            round(duration_ms, 3),
            error_type,
            mask_sensitive_data(error_message) if error_message else None,
            mask_sensitive_data(response_excerpt) if response_excerpt else None,
        ))


def get_risk_policy() -> Dict[str, str]:
    """Returns the persisted action for every risk level."""
    with _connection() as conn:
        settings = {
            row["key"]: row["value"]
            for row in conn.execute(
                "SELECT key, value FROM settings WHERE key LIKE 'risk_action.%'"
            )
        }
    policy = {
        risk_level: settings.get(
            f"risk_action.{risk_level}", DEFAULT_RISK_POLICY[risk_level]
        )
        for risk_level in RISK_LEVELS
    }
    for risk_level, action in policy.items():
        if action not in POLICY_ACTIONS:
            raise ValueError(
                f"Invalid persisted action for {risk_level} risk: {action}"
            )
    return policy


def save_risk_policy(
    policy: Mapping[str, str], changed_by: str = "dashboard operator"
) -> None:
    """Validates and persists all risk-level actions as one transaction."""
    if set(policy) != set(RISK_LEVELS):
        raise ValueError("Policy must define exactly Low, Medium, and High actions")
    invalid_actions = {
        action for action in policy.values() if action not in POLICY_ACTIONS
    }
    if invalid_actions:
        raise ValueError(f"Invalid policy actions: {sorted(invalid_actions)}")

    previous_policy = get_risk_policy()
    if dict(policy) == previous_policy:
        return
    with _connection() as conn:
        conn.executemany(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [
                (f"risk_action.{risk_level}", policy[risk_level])
                for risk_level in RISK_LEVELS
            ],
        )
        conn.execute(
            "INSERT INTO policy_events "
            "(event_id, timestamp, changed_by, previous_policy, new_policy) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                uuid.uuid4().hex,
                _utc_now(),
                mask_sensitive_data(changed_by.strip() or "dashboard operator"),
                json.dumps(previous_policy, sort_keys=True),
                json.dumps(dict(policy), sort_keys=True),
            ),
        )


def get_policy_history(limit: int = 100) -> list[Dict[str, Any]]:
    """Returns most recent administrator risk-policy changes."""
    if limit < 1:
        raise ValueError("limit must be positive")
    with _connection() as conn:
        rows = conn.execute(
            """
            SELECT timestamp, changed_by, previous_policy, new_policy
            FROM policy_events
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(row) for row in rows]


def get_session_summaries() -> list[Dict[str, Any]]:
    """Returns per-session lifecycle and risk-count summaries for the SOC UI."""
    with _connection() as conn:
        rows = conn.execute("""
            SELECT s.session_id, s.started_at, s.last_activity_at, s.ended_at,
                   COUNT(i.id) AS interaction_count,
                   SUM(CASE WHEN i.risk_level = 'Low' THEN 1 ELSE 0 END) AS low_count,
                   SUM(CASE WHEN i.risk_level = 'Medium' THEN 1 ELSE 0 END) AS medium_count,
                   SUM(CASE WHEN i.risk_level = 'High' THEN 1 ELSE 0 END) AS high_count,
                   SUM(CASE WHEN i.policy_action = 'block' THEN 1 ELSE 0 END) AS blocked_count,
                   (SELECT COUNT(*) FROM tool_events AS te
                    WHERE te.session_id = s.session_id) AS tool_event_count
            FROM sessions AS s
            LEFT JOIN interactions AS i ON i.session_id = s.session_id
            GROUP BY s.session_id
            ORDER BY s.last_activity_at DESC
        """)
        return [dict(row) for row in rows]


def get_interaction_events(interaction_id: str) -> list[Dict[str, Any]]:
    """Returns lifecycle events for one interaction in chronological order."""
    with _connection() as conn:
        rows = conn.execute(
            """
            SELECT timestamp, event_type, details
            FROM interaction_events
            WHERE interaction_id = ?
            ORDER BY timestamp
            """,
            (interaction_id,),
        )
        return [dict(row) for row in rows]


def get_database_status() -> Dict[str, Any]:
    """Returns read-only database health and telemetry counts for administrators."""
    table_names = (
        "interactions",
        "sessions",
        "tool_events",
        "model_events",
        "policy_events",
    )
    with _connection() as conn:
        integrity = conn.execute("PRAGMA quick_check").fetchone()[0]
        counts = {
            table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in table_names
        }
        latest = conn.execute(
            "SELECT MAX(timestamp) FROM interactions"
        ).fetchone()[0]
    path = Path(DB_NAME)
    return {
        "path": str(path.resolve()),
        "exists": path.exists(),
        "size_bytes": path.stat().st_size if path.exists() else 0,
        "integrity": integrity,
        "latest_interaction_at": latest,
        **{f"{table}_count": count for table, count in counts.items()},
    }


def create_database_backup() -> bytes:
    """Creates a consistent SQLite snapshot for the SOC administrator to download."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as backup_file:
        backup_path = Path(backup_file.name)
    try:
        with closing(sqlite3.connect(DB_NAME)) as source, closing(
            sqlite3.connect(backup_path)
        ) as destination:
            source.backup(destination)
        return backup_path.read_bytes()
    finally:
        backup_path.unlink(missing_ok=True)