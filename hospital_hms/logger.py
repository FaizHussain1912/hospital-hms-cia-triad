"""
logger.py
Activity and Integrity Audit Logging helper for recording all user actions.
"""

from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from typing import Any, Optional

from database import DEFAULT_DB_PATH, get_connection


def utc_timestamp() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def log_action(
    user_id: Optional[int],
    role: str,
    action: str,
    details: str = "",
    db_path: Path | str = DEFAULT_DB_PATH,
) -> int:
    """
    Insert an audit log record into the logs table.
    Returns the inserted log_id.
    """
    if not role or not action:
        raise ValueError("Both 'role' and 'action' are required for logging.")

    conn: Optional[sqlite3.Connection] = None
    try:
        conn = get_connection(db_path)
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO logs (user_id, role, action, timestamp, details)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, role, action, utc_timestamp(), details),
        )
        conn.commit()
        return int(cursor.lastrowid)
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to write audit log: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()


def get_logs(
    limit: int = 200,
    role_filter: Optional[str] = None,
    action_filter: Optional[str] = None,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> list[dict[str, Any]]:
    """Fetch audit logs in reverse chronological order with optional filters."""
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = get_connection(db_path)
        query = "SELECT log_id, user_id, role, action, timestamp, details FROM logs WHERE 1=1"
        params: list[Any] = []

        if role_filter and role_filter != "All":
            query += " AND role = ?"
            params.append(role_filter)

        if action_filter and action_filter != "All":
            query += " AND action = ?"
            params.append(action_filter)

        query += " ORDER BY log_id DESC LIMIT ?"
        params.append(limit)

        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to retrieve audit logs: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()
