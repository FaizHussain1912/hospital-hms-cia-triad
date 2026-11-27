"""
database.py
SQLite database initialization, schema constraints, and default user seeding
for the GDPR-Compliant Mini Hospital Management System.
"""

from pathlib import Path
import sqlite3
from typing import Optional

from security import hash_password


DEFAULT_DB_PATH = Path(__file__).resolve().parent / "hospital.db"

DEFAULT_USERS = [
    ("admin", "admin123", "admin"),
    ("Dr. Bob", "doc123", "doctor"),
    ("Alice_recep", "rec123", "receptionist"),
]


def get_connection(db_path: Path | str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Open a SQLite connection with Row factory and foreign key enforcement."""
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Path | str = DEFAULT_DB_PATH) -> None:
    """Create the users, patients, and logs tables with integrity constraints."""
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = get_connection(db_path)
        cursor = conn.cursor()

        # Table: users
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'doctor', 'receptionist'))
            );
            """
        )

        # Table: patients
        # Includes all required assignment columns + fields ready for Fernet & GDPR retention
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS patients (
                patient_id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                contact TEXT NOT NULL,
                diagnosis TEXT NOT NULL,
                anonymized_name TEXT,
                anonymized_contact TEXT,
                encrypted_name TEXT,
                encrypted_contact TEXT,
                encrypted_diagnosis TEXT,
                is_anonymized INTEGER NOT NULL DEFAULT 0 CHECK(is_anonymized IN (0, 1)),
                date_added TEXT NOT NULL,
                retention_days INTEGER NOT NULL DEFAULT 90 CHECK(retention_days > 0)
            );
            """
        )

        # Table: logs
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS logs (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                role TEXT NOT NULL,
                action TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                details TEXT,
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL
            );
            """
        )

        conn.commit()
    except sqlite3.Error as exc:
        raise RuntimeError(f"Database initialization failed: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()


def seed_default_users(db_path: Path | str = DEFAULT_DB_PATH) -> int:
    """
    Insert the default users (admin, Dr. Bob, Alice_recep) if they do not exist.
    Returns the number of newly inserted users.
    """
    conn: Optional[sqlite3.Connection] = None
    inserted = 0
    try:
        conn = get_connection(db_path)
        cursor = conn.cursor()
        for username, plaintext_password, role in DEFAULT_USERS:
            cursor.execute("SELECT user_id FROM users WHERE username = ?", (username,))
            if cursor.fetchone() is None:
                cursor.execute(
                    "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                    (username, hash_password(plaintext_password), role),
                )
                inserted += 1
        conn.commit()
        return inserted
    except sqlite3.Error as exc:
        raise RuntimeError(f"Seeding default users failed: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()


def setup_database(db_path: Path | str = DEFAULT_DB_PATH) -> None:
    """Initialize tables and seed default users."""
    init_db(db_path)
    seed_default_users(db_path)


if __name__ == "__main__":
    setup_database()
    print(f"Database ready at: {DEFAULT_DB_PATH}")
