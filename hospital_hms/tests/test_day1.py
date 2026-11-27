"""
test_day1.py
Unit and integration tests for Day 1:
- Database initialization & constraints
- Default user seeding & idempotency
- Password hashing & verification
- Authentication (valid + invalid)
- Activity logging & filtering
"""

from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

# Ensure hospital_hms root is importable
ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from auth import authenticate_user, logout_user
from database import get_connection, init_db, seed_default_users, setup_database
from logger import get_logs, log_action
from security import hash_password, verify_password


class TestDay1Core(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_hospital.db"
        setup_database(self.db_path)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_tables_created(self) -> None:
        conn = get_connection(self.db_path)
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table';"
            ).fetchall()
        }
        conn.close()
        self.assertTrue({"users", "patients", "logs"}.issubset(tables))

    def test_seed_default_users_idempotent(self) -> None:
        # Already seeded in setUp; calling again should insert 0 new users
        inserted_again = seed_default_users(self.db_path)
        self.assertEqual(inserted_again, 0)

        conn = get_connection(self.db_path)
        count = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        conn.close()
        self.assertEqual(count, 3)

    def test_role_check_constraint(self) -> None:
        conn = get_connection(self.db_path)
        with self.assertRaises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                ("hacker", hash_password("pass123"), "superadmin"),
            )
            conn.commit()
        conn.close()

    def test_password_hashing_and_verification(self) -> None:
        h1 = hash_password("secret123")
        h2 = hash_password("secret123")
        self.assertNotEqual(h1, h2)  # random salt per hash
        self.assertTrue(verify_password("secret123", h1))
        self.assertFalse(verify_password("wrongpass", h1))
        self.assertFalse(verify_password("", h1))

    def test_authenticate_all_default_users(self) -> None:
        creds = [
            ("admin", "admin123", "admin"),
            ("Dr. Bob", "doc123", "doctor"),
            ("Alice_recep", "rec123", "receptionist"),
        ]
        for username, password, expected_role in creds:
            user = authenticate_user(username, password, db_path=self.db_path)
            self.assertIsNotNone(user)
            self.assertEqual(user["username"], username)
            self.assertEqual(user["role"], expected_role)

        logs = get_logs(action_filter="login", db_path=self.db_path)
        self.assertEqual(len(logs), 3)

    def test_failed_login_is_logged(self) -> None:
        self.assertIsNone(authenticate_user("admin", "wrongpass", db_path=self.db_path))
        self.assertIsNone(authenticate_user("nobody", "pass", db_path=self.db_path))

        failed_logs = get_logs(action_filter="failed_login", db_path=self.db_path)
        self.assertEqual(len(failed_logs), 2)

    def test_logout_and_custom_logging(self) -> None:
        user = authenticate_user("admin", "admin123", db_path=self.db_path)
        self.assertIsNotNone(user)
        logout_user(user, db_path=self.db_path)
        log_id = log_action(
            user["user_id"], user["role"], "view", "Viewed test record", db_path=self.db_path
        )
        self.assertGreater(log_id, 0)

        admin_logs = get_logs(role_filter="admin", db_path=self.db_path)
        actions = {entry["action"] for entry in admin_logs}
        self.assertTrue({"login", "logout", "view"}.issubset(actions))


if __name__ == "__main__":
    unittest.main(verbosity=2)
