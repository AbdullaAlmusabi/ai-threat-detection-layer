"""
database.py - Secure SQLite persistence manager for interaction logging and alerts.
"""

import os
import sqlite3
import logging
from datetime import datetime
from typing import Optional

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

DB_FOLDER = "database"
DB_NAME = os.path.join(DB_FOLDER, "security_logs.db")

def init_db() -> None:
    """Initializes the SQLite database and security log schema safely."""
    # Ensure directory exists before connecting
    if not os.path.exists(DB_FOLDER):
        os.makedirs(DB_FOLDER)

    conn: Optional[sqlite3.Connection] = None
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS interactions (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                prompt_excerpt TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                alert_reason TEXT NOT NULL
            )
        ''')
        conn.commit()
    except sqlite3.Error as e:
        logger.error(f"Database initialization failed: {e}")
        raise
    finally:
        if conn is not None:
            conn.close()

def log_interaction(interaction_id: str, prompt_excerpt: str, risk_level: str, reason: str) -> None:
    """
    Safely logs an interaction record using parameterized queries to prevent SQL injection.
    Stores masked excerpts to protect sensitive data privacy.
    """
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT OR REPLACE INTO interactions (id, timestamp, prompt_excerpt, risk_level, alert_reason)
            VALUES (?, ?, ?, ?, ?)
        ''', (interaction_id, datetime.now().isoformat(), prompt_excerpt, risk_level, reason))
        conn.commit()
    except sqlite3.Error as e:
        logger.error(f"Failed to write interaction log {interaction_id}: {e}")
    finally:
        if conn is not None:
            conn.close()