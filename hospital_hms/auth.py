"""
auth.py
User authentication and session logout with automatic audit logging.
"""

from pathlib import Path
import sqlite3
from typing import Any, Optional

from database import DEFAULT_DB_PATH, get_connection
from logger import log_action
from security import verify_password


def authenticate_user(
    username: str,
    password: str,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> Optional[dict[str, Any]]:
    """
    Authenticate a user by username and password.
    Logs both successful logins and failed attempts for accountability.
    Returns user dict on success, or None on failure.
    """
    clean_username = (username or "").strip()
    if not clean_username or not password:
        return None

    conn: Optional[sqlite3.Connection] = None
    try:
        conn = get_connection(db_path)
        row = conn.execute(
            "SELECT user_id, username, password, role FROM users WHERE username = ?",
            (clean_username,),
        ).fetchone()
    except sqlite3.Error as exc:
        raise RuntimeError(f"Authentication database error: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()

    if row is None:
        log_action(
            user_id=None,
            role="unknown",
            action="failed_login",
            details=f"Login failed: unknown username '{clean_username}'",
            db_path=db_path,
        )
        return None

    if not verify_password(password, row["password"]):
        log_action(
            user_id=row["user_id"],
            role=row["role"],
            action="failed_login",
            details=f"Login failed: invalid password for '{clean_username}'",
            db_path=db_path,
        )
        return None

    user_info = {
        "user_id": row["user_id"],
        "username": row["username"],
        "role": row["role"],
    }
    log_action(
        user_id=user_info["user_id"],
        role=user_info["role"],
        action="login",
        details=f"User '{user_info['username']}' logged in successfully",
        db_path=db_path,
    )
    return user_info


def logout_user(user: dict[str, Any], db_path: Path | str = DEFAULT_DB_PATH) -> None:
    """Record user logout event in the audit log."""
    if not user:
        return
    log_action(
        user_id=user.get("user_id"),
        role=user.get("role", "unknown"),
        action="logout",
        details=f"User '{user.get('username', 'unknown')}' logged out",
        db_path=db_path,
    )
