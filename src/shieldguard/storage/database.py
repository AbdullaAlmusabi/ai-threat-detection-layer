"""
database.py - Secure SQLite persistence manager for interaction logging and alerts.
"""

import json
import sqlite3
import logging
import tempfile
import uuid
import hashlib
import os
import threading
from contextlib import closing, contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from shieldguard.paths import DEFAULT_DATABASE
from typing import Any, Dict, Generator, Mapping, Optional

from shieldguard.detection.detector import (
    DEFAULT_DETECTOR_SETTINGS,
    DetectorSettings,
    mask_sensitive_data,
    validate_detector_settings,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

DB_FOLDER = DEFAULT_DATABASE.parent
DB_NAME = os.environ.get("DATABASE_PATH", str(DEFAULT_DATABASE))
RISK_LEVELS = ("Low", "Medium", "High")
POLICY_ACTIONS = ("allow", "warn", "block")
DEFAULT_RISK_POLICY = {risk_level: "warn" for risk_level in RISK_LEVELS}


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_NAME)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


_thread_connections = threading.local()


def _pooling() -> bool:
    """SHIELDGUARD_DB_POOL=1 (set by the gateway server): keep one connection per thread.

    The gateway writes about ten records per request. Opening the file for each of them cost
    most of a request's own time (several ms per open on Windows), and requests queued behind
    one another. Pooled connections use SQLite's write-ahead log (set by init_db), so a commit
    does not rewrite the main file and readers such as the SOC do not block writers.
    """
    return os.environ.get("SHIELDGUARD_DB_POOL") == "1"


def _acquire() -> tuple[sqlite3.Connection, bool]:
    """A connection, and whether it is pooled (then it must not be closed)."""
    if not _pooling():
        return _connect(), False
    connections = _thread_connections.__dict__.setdefault("by_path", {})
    connection = connections.get(DB_NAME)
    if connection is None:
        connection = connections[DB_NAME] = _connect()
    return connection, True


@contextmanager
def _connection() -> Generator[sqlite3.Connection, None, None]:
    connection, pooled = _acquire()
    try:
        with connection:
            yield connection
    finally:
        if not pooled:
            connection.close()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def _write_transaction() -> Generator[sqlite3.Connection, None, None]:
    """One IMMEDIATE transaction: the write lock is taken before anything is read.

    Without it, two writers could both read the same last audit hash and fork the chain.
    """
    connection, pooled = _acquire()
    try:
        connection.execute("BEGIN IMMEDIATE")
        try:
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
    finally:
        if not pooled:
            connection.close()


def _canonical_hash(payload: Mapping[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _append_audit(
    conn: sqlite3.Connection, record_type: str, record_id: str, payload: Mapping[str, Any]
) -> str:
    """Appends a hash-linked audit record inside the caller's write transaction."""
    if not record_type.strip() or not record_id.strip():
        raise ValueError("Audit record type and ID must not be empty")
    payload_hash = _canonical_hash(payload)
    previous = conn.execute(
        "SELECT record_hash FROM audit_chain ORDER BY sequence DESC LIMIT 1"
    ).fetchone()
    previous_hash = previous["record_hash"] if previous else "0" * 64
    record_hash = hashlib.sha256(f"{previous_hash}:{payload_hash}".encode("ascii")).hexdigest()
    conn.execute(
        """
        INSERT INTO audit_chain
            (record_type, record_id, timestamp, payload_hash, previous_hash, record_hash)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (record_type, record_id, _utc_now(), payload_hash, previous_hash, record_hash),
    )
    return record_hash


def append_audit_record(
    record_type: str,
    record_id: str,
    payload: Mapping[str, Any],
) -> str:
    """Appends a hash-linked audit record and returns its chain hash."""
    with _write_transaction() as conn:
        return _append_audit(conn, record_type, record_id, payload)


# The interaction columns whose saved values are sealed in the audit chain. Fixed, so
# that adding a column later does not make every earlier record look edited.
INTERACTION_STATE_COLUMNS = (
    "id", "timestamp", "session_id", "prompt_excerpt", "risk_level", "alert_reason",
    "tool_name", "tool_arguments", "policy_action", "outcome", "duration_ms", "error_type",
    "error_message", "response_excerpt", "model_name", "tenant_id", "user_id",
    "client_label", "client_id",
)


def _interaction_state(row: Mapping[str, Any]) -> Dict[str, Any]:
    return {column: row[column] for column in INTERACTION_STATE_COLUMNS}


def _seal_interaction(conn: sqlite3.Connection, interaction_id: str) -> None:
    """Records the hash of an interaction row exactly as saved, in the same transaction."""
    row = conn.execute("SELECT * FROM interactions WHERE id = ?", (interaction_id,)).fetchone()
    if row is not None:
        _append_audit(conn, "interaction_state", interaction_id, _interaction_state(row))


def verify_audit_chain() -> Dict[str, Any]:
    """Verifies hash links and returns a tamper-detection summary."""
    with _connection() as conn:
        rows = conn.execute(
            """
            SELECT sequence, record_type, record_id, payload_hash,
                   previous_hash, record_hash
            FROM audit_chain
            ORDER BY sequence
            """
        ).fetchall()
    valid = True
    first_bad_sequence: Optional[int] = None
    expected_previous = "0" * 64
    sealed: Dict[str, str] = {}
    for row in rows:
        record_hash = hashlib.sha256(
            f"{expected_previous}:{row['payload_hash']}".encode("ascii")
        ).hexdigest()
        if row["previous_hash"] != expected_previous or row["record_hash"] != record_hash:
            valid = False
            first_bad_sequence = row["sequence"]
            break
        expected_previous = row["record_hash"]
        if row["record_type"] == "interaction_state":
            sealed[row["record_id"]] = row["payload_hash"]  # latest state wins

    # Compare every interaction row with the hash sealed when it was last written.
    with _connection() as conn:
        current = {
            row["id"]: _canonical_hash(_interaction_state(row))
            for row in conn.execute("SELECT * FROM interactions")
        }
    edited = sorted(i for i, digest in current.items() if i in sealed and sealed[i] != digest)
    deleted = sorted(i for i in sealed if i not in current)
    unverified = sum(1 for i in current if i not in sealed)
    return {
        "valid": valid and not edited and not deleted,
        "chain_valid": valid,
        "count": len(rows),
        "first_bad_sequence": first_bad_sequence,
        "interactions_verified": len(current) - unverified - len(edited),
        "interactions_unverified": unverified,
        "edited_interactions": edited[:50],
        "edited_count": len(edited),
        "deleted_interactions": deleted[:50],
        "deleted_count": len(deleted),
    }

def init_db() -> None:
    """Creates telemetry tables and migrates older interaction schemas."""
    Path(DB_NAME).parent.mkdir(parents=True, exist_ok=True)
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = _connect()
        if _pooling():
            conn.execute("PRAGMA journal_mode = WAL")  # stays set in the database file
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
            "tenant_id": "TEXT",
            "user_id": "TEXT",
            "client_label": "TEXT",
            "client_id": "TEXT",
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
            CREATE TABLE IF NOT EXISTS session_access_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                action TEXT NOT NULL CHECK(action IN ('blocked', 'unblocked')),
                changed_by TEXT NOT NULL,
                FOREIGN KEY(session_id) REFERENCES sessions(session_id)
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
        model_columns = {row["name"] for row in cursor.execute("PRAGMA table_info(model_events)")}
        if "thinking" not in model_columns:
            cursor.execute("ALTER TABLE model_events ADD COLUMN thinking TEXT")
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
            CREATE TABLE IF NOT EXISTS detector_settings_events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                changed_by TEXT NOT NULL,
                previous_settings TEXT NOT NULL,
                new_settings TEXT NOT NULL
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
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_chain (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                record_type TEXT NOT NULL,
                record_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                payload_hash TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS conversation_turns (
                turn_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                turn_number INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                prompt_excerpt TEXT NOT NULL,
                FOREIGN KEY(session_id) REFERENCES sessions(session_id),
                UNIQUE(session_id, turn_number)
            )
        """)
        session_columns = {
            row["name"] for row in cursor.execute("PRAGMA table_info(sessions)")
        }
        if "client_id" not in session_columns:
            cursor.execute("ALTER TABLE sessions ADD COLUMN client_id TEXT")
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS clients (
                client_id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                source_ip TEXT,
                app TEXT,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                blocked INTEGER NOT NULL DEFAULT 0,
                blocked_changed_at TEXT,
                blocked_changed_by TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS conversation_chain (
                link_hash TEXT NOT NULL,
                client_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                position INTEGER NOT NULL,
                role TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (client_id, link_hash)
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS conversation_links (
                fingerprint TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                linked_at TEXT NOT NULL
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
            "SELECT ended_at FROM sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        if existing and existing["ended_at"] is not None:
            raise ValueError(f"Session is already closed: {session_id}")
        if not existing:
            conn.execute(
                "INSERT INTO sessions "
                "(session_id, started_at, last_activity_at) "
                "VALUES (?, ?, ?)",
                (session_id, now, now),
            )


def is_session_ended(session_id: str) -> bool:
    """True when an administrator (or a caller) has closed this session."""
    with _connection() as conn:
        row = conn.execute(
            "SELECT ended_at FROM sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
    return bool(row and row["ended_at"])


def end_session(session_id: str) -> None:
    """Marks a session as ended without changing its interaction records."""
    with _connection() as conn:
        conn.execute(
            "UPDATE sessions SET ended_at = ? "
            "WHERE session_id = ? AND ended_at IS NULL",
            (_utc_now(), session_id),
        )


def is_session_blocked(session_id: str) -> bool:
    """Returns whether the latest administrator action blocks this session."""
    with _connection() as conn:
        row = conn.execute(
            """
            SELECT action FROM session_access_events
            WHERE session_id = ?
            ORDER BY sequence DESC
            LIMIT 1
            """,
            (session_id,),
        ).fetchone()
    return row is not None and row["action"] == "blocked"


def block_session(
    session_id: str,
    changed_by: str = "dashboard operator",
) -> None:
    """Blocks future requests carrying this client session's identifier."""
    if not session_id.strip():
        raise ValueError("session_id must not be empty")
    safe_changed_by = mask_sensitive_data(
        changed_by.strip() or "dashboard operator"
    )
    with _connection() as conn:
        exists = conn.execute(
            "SELECT 1 FROM sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        if exists is None:
            raise ValueError("Cannot block a session that has not been recorded")
        previous = conn.execute(
            """
            SELECT action FROM session_access_events
            WHERE session_id = ?
            ORDER BY sequence DESC
            LIMIT 1
            """,
            (session_id,),
        ).fetchone()
        if previous is not None and previous["action"] == "blocked":
            return
        conn.execute(
            """
            INSERT INTO session_access_events
                (session_id, timestamp, action, changed_by)
            VALUES (?, ?, 'blocked', ?)
            """,
            (session_id, _utc_now(), safe_changed_by),
        )
    append_audit_record(
        "session_access_change",
        session_id,
        {"action": "blocked", "changed_by": safe_changed_by},
    )


def unblock_session(
    session_id: str,
    changed_by: str = "dashboard operator",
) -> None:
    """Allows a previously blocked client session to resume."""
    if not session_id.strip():
        raise ValueError("session_id must not be empty")
    safe_changed_by = mask_sensitive_data(
        changed_by.strip() or "dashboard operator"
    )
    with _connection() as conn:
        exists = conn.execute(
            "SELECT 1 FROM sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        if exists is None:
            raise ValueError("Cannot unblock a session that has not been recorded")
        previous = conn.execute(
            """
            SELECT action FROM session_access_events
            WHERE session_id = ?
            ORDER BY sequence DESC
            LIMIT 1
            """,
            (session_id,),
        ).fetchone()
        if previous is None or previous["action"] != "blocked":
            return
        conn.execute(
            """
            INSERT INTO session_access_events
                (session_id, timestamp, action, changed_by)
            VALUES (?, ?, 'unblocked', ?)
            """,
            (session_id, _utc_now(), safe_changed_by),
        )
    append_audit_record(
        "session_access_change",
        session_id,
        {"action": "unblocked", "changed_by": safe_changed_by},
    )


def get_session_access_history(session_id: str) -> list[Dict[str, Any]]:
    """Returns block and unblock actions for one client session."""
    with _connection() as conn:
        rows = conn.execute(
            """
            SELECT timestamp, action, changed_by
            FROM session_access_events
            WHERE session_id = ?
            ORDER BY sequence DESC
            """,
            (session_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_session_interactions(
    session_id: str,
) -> list[Dict[str, Any]]:
    """Returns chronological interaction records for one session."""
    with _connection() as conn:
        rows = conn.execute(
            "SELECT * FROM interactions WHERE session_id = ? ORDER BY timestamp",
            (session_id,),
        )
        return [dict(row) for row in rows]


# Prompts, answers and model reasoning are kept (redacted) up to this length.
FULL_TEXT_LIMIT = 20_000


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
    tenant_id: Optional[str] = None,
    user_id: Optional[str] = None,
    client_label: Optional[str] = None,
    client_id: Optional[str] = None,
) -> None:
    """Creates an interaction record and its initial audit event."""
    if risk_level not in RISK_LEVELS:
        raise ValueError(f"Unknown risk level: {risk_level}")
    if policy_action not in POLICY_ACTIONS:
        raise ValueError(f"Unknown policy action: {policy_action}")
    if tenant_id is not None and (not tenant_id.strip() or len(tenant_id) > 128):
        raise ValueError("tenant_id must be 1-128 characters")
    if user_id is not None and (not user_id.strip() or len(user_id) > 128):
        raise ValueError("user_id must be 1-128 characters")
    serialized_args = (
        json.dumps(tool_arguments, sort_keys=True, default=str)
        if isinstance(tool_arguments, (dict, list))
        else str(tool_arguments) if tool_arguments is not None else None
    )
    now = _utc_now()
    try:
        with _write_transaction() as conn:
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
                     model_name, tenant_id, user_id, client_label, client_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                interaction_id,
                session_id,
                now,
                mask_sensitive_data(prompt_excerpt, FULL_TEXT_LIMIT),
                risk_level,
                mask_sensitive_data(reason),
                tool_name,
                mask_sensitive_data(serialized_args) if serialized_args else None,
                policy_action,
                outcome,
                model_name,
                tenant_id,
                user_id,
                client_label[:128] if client_label else None,
                client_id,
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
            _append_audit(
                conn,
                "interaction",
                interaction_id,
                {
                    "session_id": session_id,
                    "risk_level": risk_level,
                    "policy_action": policy_action,
                    "outcome": outcome,
                    "tenant_id": tenant_id,
                    "user_id": user_id,
                },
            )
            _seal_interaction(conn, interaction_id)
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
    with _write_transaction() as conn:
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
                mask_sensitive_data(response_excerpt, FULL_TEXT_LIMIT) if response_excerpt else None,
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
        _append_audit(
            conn,
            "interaction_complete",
            interaction_id,
            {
                "outcome": outcome,
                "duration_ms": round(duration_ms, 3),
                "error_type": error_type,
            },
        )
        _seal_interaction(conn, interaction_id)


def update_interaction_risk(
    interaction_id: str,
    risk_level: str,
    reason: str,
    policy_action: str,
    *,
    source: str,
) -> None:
    """Merges a later scan result into an interaction using redacted audit data."""
    if risk_level not in RISK_LEVELS:
        raise ValueError(f"Unknown risk level: {risk_level}")
    if policy_action not in POLICY_ACTIONS:
        raise ValueError(f"Unknown policy action: {policy_action}")
    if not source.strip():
        raise ValueError("source must not be empty")
    now = _utc_now()
    details = {
        "source": source,
        "risk_level": risk_level,
        "policy_action": policy_action,
        "reason": mask_sensitive_data(reason),
    }
    with _write_transaction() as conn:
        cursor = conn.execute(
            "UPDATE interactions SET risk_level = ?, alert_reason = ?, "
            "policy_action = ? WHERE id = ?",
            (
                risk_level,
                mask_sensitive_data(reason),
                policy_action,
                interaction_id,
            ),
        )
        if cursor.rowcount != 1:
            raise ValueError(f"Unknown interaction ID: {interaction_id}")
        conn.execute(
            "INSERT INTO interaction_events "
            "(event_id, interaction_id, timestamp, event_type, details) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                uuid.uuid4().hex,
                interaction_id,
                now,
                "risk_updated",
                json.dumps(details, sort_keys=True),
            ),
        )
        _append_audit(conn, "interaction_risk_update", interaction_id, details)
        _seal_interaction(conn, interaction_id)


def log_interaction_event(
    interaction_id: str,
    event_type: str,
    details: Mapping[str, Any],
) -> None:
    """Stores a redacted interaction event without persisting raw excerpts."""
    if not event_type.strip():
        raise ValueError("event_type must not be empty")
    serialized_details = mask_sensitive_data(
        json.dumps(details, sort_keys=True, default=str)
    )
    with _connection() as conn:
        conn.execute(
            "INSERT INTO interaction_events "
            "(event_id, interaction_id, timestamp, event_type, details) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                uuid.uuid4().hex,
                interaction_id,
                _utc_now(),
                event_type,
                serialized_details,
            ),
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
    if outcome not in ("completed", "blocked", "failed", "requested"):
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
    append_audit_record(
        "tool_event",
        interaction_id,
        {
            "session_id": session_id,
            "tool_name": tool_name,
            "authorization": authorization,
            "outcome": outcome,
        },
    )


def log_model_event(
    interaction_id: str,
    model_name: str,
    outcome: str,
    duration_ms: float,
    *,
    error_type: Optional[str] = None,
    error_message: Optional[str] = None,
    response_excerpt: Optional[str] = None,
    thinking: Optional[str] = None,
) -> None:
    """Records a model-provider call outcome, with the redacted answer and reasoning."""
    if outcome not in ("completed", "failed"):
        raise ValueError(f"Unknown model call outcome: {outcome}")
    if duration_ms < 0:
        raise ValueError("duration_ms must not be negative")
    with _connection() as conn:
        conn.execute("""
            INSERT INTO model_events
                (event_id, interaction_id, timestamp, model_name, outcome,
                 duration_ms, error_type, error_message, response_excerpt, thinking)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            uuid.uuid4().hex,
            interaction_id,
            _utc_now(),
            model_name,
            outcome,
            round(duration_ms, 3),
            error_type,
            mask_sensitive_data(error_message) if error_message else None,
            mask_sensitive_data(response_excerpt, FULL_TEXT_LIMIT) if response_excerpt else None,
            mask_sensitive_data(thinking, FULL_TEXT_LIMIT) if thinking else None,
        ))
    append_audit_record(
        "model_event",
        interaction_id,
        {
            "model_name": model_name,
            "outcome": outcome,
            "duration_ms": round(duration_ms, 3),
            "error_type": error_type,
        },
    )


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


def get_detector_settings() -> DetectorSettings:
    """Returns the persisted heuristic detector settings or their defaults."""
    with _connection() as conn:
        row = conn.execute(
            "SELECT value FROM settings WHERE key = 'detector_settings'"
        ).fetchone()
    if row is None:
        return DEFAULT_DETECTOR_SETTINGS
    try:
        values = json.loads(row["value"])
        if not isinstance(values, dict):
            raise ValueError("Detector settings must be a JSON object")
        settings = DetectorSettings(**values)
        return validate_detector_settings(settings)
    except (TypeError, ValueError, json.JSONDecodeError) as error:
        raise ValueError("Persisted detector settings are invalid") from error


def save_detector_settings(
    settings: DetectorSettings,
    changed_by: str = "dashboard operator",
) -> None:
    """Validates and persists detector settings with an auditable change record."""
    validate_detector_settings(settings)
    previous_settings = get_detector_settings()
    if settings == previous_settings:
        return

    safe_changed_by = mask_sensitive_data(
        changed_by.strip() or "dashboard operator"
    )
    previous_values = asdict(previous_settings)
    new_values = asdict(settings)
    with _connection() as conn:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('detector_settings', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (json.dumps(new_values, sort_keys=True),),
        )
        conn.execute(
            "INSERT INTO detector_settings_events "
            "(event_id, timestamp, changed_by, previous_settings, new_settings) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                uuid.uuid4().hex,
                _utc_now(),
                safe_changed_by,
                json.dumps(previous_values, sort_keys=True),
                json.dumps(new_values, sort_keys=True),
            ),
        )
    append_audit_record(
        "detector_settings_change",
        "detector_settings",
        {
            "changed_by": safe_changed_by,
            "previous_settings": previous_values,
            "new_settings": new_values,
        },
    )


def get_detector_settings_history(limit: int = 100) -> list[Dict[str, Any]]:
    """Returns recent detector-tuning changes for administrator review."""
    if limit < 1:
        raise ValueError("limit must be positive")
    with _connection() as conn:
        rows = conn.execute(
            """
            SELECT timestamp, changed_by, previous_settings, new_settings
            FROM detector_settings_events
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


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
    append_audit_record(
        "policy_change",
        changed_by.strip() or "dashboard operator",
        {
            "previous_policy": previous_policy,
            "new_policy": dict(policy),
        },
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
                    WHERE te.session_id = s.session_id) AS tool_event_count,
                   (SELECT action FROM session_access_events AS sae
                    WHERE sae.session_id = s.session_id
                    ORDER BY sae.sequence DESC LIMIT 1) AS access_action,
                   (SELECT timestamp FROM session_access_events AS sae
                    WHERE sae.session_id = s.session_id
                    ORDER BY sae.sequence DESC LIMIT 1) AS access_changed_at,
                   (SELECT changed_by FROM session_access_events AS sae
                    WHERE sae.session_id = s.session_id
                    ORDER BY sae.sequence DESC LIMIT 1) AS access_changed_by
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


def get_interaction_details(interaction_id: str) -> Dict[str, Any]:
    """Returns one interaction and its provider/tool/event telemetry."""
    with _connection() as conn:
        interaction = conn.execute(
            "SELECT * FROM interactions WHERE id = ?",
            (interaction_id,),
        ).fetchone()
        if interaction is None:
            raise ValueError(f"Unknown interaction ID: {interaction_id}")
        tool_events = conn.execute(
            "SELECT * FROM tool_events WHERE interaction_id = ? ORDER BY timestamp",
            (interaction_id,),
        ).fetchall()
        model_events = conn.execute(
            "SELECT * FROM model_events WHERE interaction_id = ? ORDER BY timestamp",
            (interaction_id,),
        ).fetchall()
        interaction_events = conn.execute(
            "SELECT timestamp, event_type, details FROM interaction_events "
            "WHERE interaction_id = ? ORDER BY timestamp",
            (interaction_id,),
        ).fetchall()
    return {
        "interaction": dict(interaction),
        "tool_events": [dict(row) for row in tool_events],
        "model_events": [dict(row) for row in model_events],
        "events": [dict(row) for row in interaction_events],
    }


def log_conversation_turn(
    session_id: str,
    turn_number: int,
    prompt_excerpt: str,
) -> None:
    """Persists a redacted prompt excerpt for multi-turn session analysis."""
    if turn_number < 1:
        raise ValueError("turn_number must be positive")
    with _connection() as conn:
        conn.execute(
            """
            INSERT INTO conversation_turns
                (turn_id, session_id, turn_number, timestamp, prompt_excerpt)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                uuid.uuid4().hex,
                session_id,
                turn_number,
                _utc_now(),
                mask_sensitive_data(prompt_excerpt),
            ),
        )


def touch_client(client_id: str, label: str, source_ip: Optional[str], app: str) -> bool:
    """Records that a client was seen and returns whether it is blocked."""
    now = _utc_now()
    with _connection() as conn:
        conn.execute(
            """
            INSERT INTO clients (client_id, label, source_ip, app, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(client_id) DO UPDATE SET last_seen = excluded.last_seen,
                label = excluded.label
            """,
            (client_id, label[:128], source_ip, app[:64], now, now),
        )
        row = conn.execute(
            "SELECT blocked FROM clients WHERE client_id = ?", (client_id,)
        ).fetchone()
    return bool(row["blocked"])


def set_client_blocked(client_id: str, blocked: bool, changed_by: str = "SOC console") -> None:
    """Blocks or unblocks every request from a client, recorded in the audit chain."""
    now = _utc_now()
    actor = mask_sensitive_data(changed_by.strip() or "SOC console")[:120]
    with _connection() as conn:
        updated = conn.execute(
            "UPDATE clients SET blocked = ?, blocked_changed_at = ?, blocked_changed_by = ? "
            "WHERE client_id = ?",
            (int(blocked), now, actor, client_id),
        ).rowcount
    if not updated:
        raise ValueError(f"Unknown client: {client_id}")
    append_audit_record(
        "client_access",
        client_id,
        {"action": "blocked" if blocked else "unblocked", "changed_by": actor},
    )


def get_clients() -> list[Dict[str, Any]]:
    """Per-client summaries for the SOC."""
    with _connection() as conn:
        rows = conn.execute("""
            SELECT c.*,
                   (SELECT COUNT(*) FROM sessions s WHERE s.client_id = c.client_id) AS session_count,
                   (SELECT COUNT(*) FROM interactions i WHERE i.client_id = c.client_id) AS interaction_count,
                   (SELECT COUNT(*) FROM interactions i WHERE i.client_id = c.client_id
                        AND i.risk_level = 'High') AS high_count
            FROM clients c
            ORDER BY c.last_seen DESC
        """)
        return [dict(row) for row in rows]


def assign_session_client(session_id: str, client_id: str) -> None:
    with _connection() as conn:
        conn.execute(
            "UPDATE sessions SET client_id = COALESCE(client_id, ?) WHERE session_id = ?",
            (client_id, session_id),
        )


def store_chain_links(
    client_id: str, session_id: str, links: list[tuple[int, str, str]]
) -> None:
    """Stores (position, role, link_hash) links of a conversation hash chain."""
    if not links:
        return
    now = _utc_now()
    with _connection() as conn:
        conn.executemany(
            "INSERT OR IGNORE INTO conversation_chain "
            "(link_hash, client_id, session_id, position, role, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            [(h, client_id, session_id, pos, role, now) for pos, role, h in links],
        )


def find_chain_links(client_id: str, hashes: list[str]) -> Dict[str, str]:
    """Maps the given link hashes that this client's chain already holds to session IDs."""
    if not hashes:
        return {}
    found: Dict[str, str] = {}
    with _connection() as conn:
        for start in range(0, len(hashes), 500):
            chunk = hashes[start:start + 500]
            placeholders = ",".join("?" for _ in chunk)
            for row in conn.execute(
                f"SELECT link_hash, session_id FROM conversation_chain "
                f"WHERE client_id = ? AND link_hash IN ({placeholders})",
                (client_id, *chunk),
            ):
                found[row["link_hash"]] = row["session_id"]
    return found


def link_conversation(fingerprint: str, session_id: str) -> None:
    """Associates a conversation-state fingerprint with a monitored session."""
    with _connection() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO conversation_links "
            "(fingerprint, session_id, linked_at) VALUES (?, ?, ?)",
            (fingerprint, session_id, _utc_now()),
        )


def find_conversation_session(fingerprint: str) -> Optional[str]:
    """Returns the session previously linked to a conversation fingerprint."""
    with _connection() as conn:
        row = conn.execute(
            "SELECT session_id FROM conversation_links WHERE fingerprint = ?",
            (fingerprint,),
        ).fetchone()
    return str(row["session_id"]) if row else None


def get_conversation_history(session_id: str, limit: int = 10) -> list[str]:
    """Returns the latest redacted prompt turns for session-aware analysis."""
    if limit < 1:
        raise ValueError("limit must be positive")
    with _connection() as conn:
        rows = conn.execute(
            """
            SELECT prompt_excerpt
            FROM conversation_turns
            WHERE session_id = ?
            ORDER BY turn_number DESC
            LIMIT ?
            """,
            (session_id, limit),
        ).fetchall()
    return [row["prompt_excerpt"] for row in reversed(rows)]


def get_next_conversation_turn_number(session_id: str) -> int:
    """Returns the next persistent turn number, independent of history window size."""
    with _connection() as conn:
        row = conn.execute(
            "SELECT COALESCE(MAX(turn_number), 0) + 1 AS next_turn "
            "FROM conversation_turns WHERE session_id = ?",
            (session_id,),
        ).fetchone()
    return int(row["next_turn"])


def get_database_status() -> Dict[str, Any]:
    """Returns read-only database health and telemetry counts for administrators."""
    table_names = (
        "interactions",
        "sessions",
        "tool_events",
        "model_events",
        "policy_events",
        "audit_chain",
        "conversation_turns",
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
    audit_status = verify_audit_chain()
    return {
        "path": str(path.resolve()),
        "exists": path.exists(),
        "size_bytes": path.stat().st_size if path.exists() else 0,
        "integrity": integrity,
        "audit_chain_valid": audit_status["valid"],
        "audit_chain_count": audit_status["count"],
        "audit": audit_status,
        "latest_interaction_at": latest,
        **{f"{table}_count": count for table, count in counts.items()},
    }


def check_database_integrity() -> str:
    """Runs SQLite's quick integrity check without scanning audit history."""
    with _connection() as conn:
        result = conn.execute("PRAGMA quick_check").fetchone()[0]
    return str(result)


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