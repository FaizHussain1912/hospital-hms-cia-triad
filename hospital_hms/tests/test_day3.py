"""
test_day3.py
Unit and integration tests for Day 3:
- GDPR Data Retention Timer (Active / Expiring Soon / Expired)
- GDPR Purge Expired Records + RBAC enforcement
- CSV Backup/Export (Patients & Audit Logs) + RBAC + export logging
- Real-Time Activity Analytics aggregations
- DB health check
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import tempfile
import unittest

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from auth import authenticate_user
from database import get_connection, setup_database
from gdpr_utils import (
    check_db_health,
    compute_retention_status,
    export_logs_csv,
    export_patients_csv,
    get_activity_summary,
    purge_expired_patients,
)
from logger import get_logs
from patients import add_patient, get_patients_raw


class TestDay3GDPRAvailabilityAndAnalytics(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_hospital.db"
        setup_database(self.db_path)

        self.admin = authenticate_user("admin", "admin123", db_path=self.db_path)
        self.doctor = authenticate_user("Dr. Bob", "doc123", db_path=self.db_path)
        self.receptionist = authenticate_user("Alice_recep", "rec123", db_path=self.db_path)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_retention_status_states(self) -> None:
        now = datetime(2026, 11, 24, 12, 0, 0, tzinfo=timezone.utc)

        active = compute_retention_status("2026-11-20 12:00:00 UTC", 90, now=now)
        self.assertEqual(active["retention_status"], "Active")
        self.assertFalse(active["is_expired"])
        self.assertEqual(active["days_remaining"], 86)

        expiring = compute_retention_status("2026-11-20 12:00:00 UTC", 10, now=now)
        self.assertEqual(expiring["retention_status"], "Expiring Soon")
        self.assertFalse(expiring["is_expired"])
        self.assertEqual(expiring["days_remaining"], 6)

        expired = compute_retention_status("2026-01-01 12:00:00 UTC", 30, now=now)
        self.assertEqual(expired["retention_status"], "Expired")
        self.assertTrue(expired["is_expired"])
        self.assertEqual(expired["days_remaining"], 0)

    def test_purge_expired_patients_and_rbac(self) -> None:
        # Insert 1 active patient and 1 expired patient (old date_added)
        active_pid = add_patient(
            self.admin, "Active Patient", "0300-111-2222", "Checkup", retention_days=90, db_path=self.db_path
        )
        expired_pid = add_patient(
            self.admin, "Old Patient", "0300-333-4444", "Flu", retention_days=30, db_path=self.db_path
        )
        old_date = (datetime.now(timezone.utc) - timedelta(days=60)).strftime("%Y-%m-%d %H:%M:%S UTC")
        conn = get_connection(self.db_path)
        conn.execute("UPDATE patients SET date_added = ? WHERE patient_id = ?", (old_date, expired_pid))
        conn.commit()
        conn.close()

        # Doctor & Receptionist cannot purge
        with self.assertRaises(PermissionError):
            purge_expired_patients(self.doctor, db_path=self.db_path)
        with self.assertRaises(PermissionError):
            purge_expired_patients(self.receptionist, db_path=self.db_path)

        # Admin purges expired record
        purged = purge_expired_patients(self.admin, db_path=self.db_path)
        self.assertEqual(purged, 1)

        remaining = get_patients_raw(self.admin, db_path=self.db_path, log_view=False)
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0]["patient_id"], active_pid)

        purge_logs = get_logs(action_filter="gdpr_purge", db_path=self.db_path)
        self.assertEqual(len(purge_logs), 1)

    def test_csv_exports_and_rbac(self) -> None:
        add_patient(self.admin, "Sara Noor", "0321-555-7890", "Allergy", db_path=self.db_path)

        # Admin can export raw, anonymized, and logs
        raw_csv = export_patients_csv(self.admin, mode="raw", db_path=self.db_path)
        self.assertIn("Sara Noor", raw_csv)
        anon_csv = export_patients_csv(self.admin, mode="anonymized", db_path=self.db_path)
        self.assertNotIn("Sara Noor", anon_csv)
        self.assertIn("ANON_", anon_csv)
        logs_csv = export_logs_csv(self.admin, db_path=self.db_path)
        self.assertIn("log_id,user_id,role,action,timestamp,details", logs_csv)

        # Doctor can export anonymized only (denied raw & logs)
        doc_csv = export_patients_csv(self.doctor, mode="anonymized", db_path=self.db_path)
        self.assertIn("ANON_", doc_csv)
        with self.assertRaises(PermissionError):
            export_patients_csv(self.doctor, mode="raw", db_path=self.db_path)
        with self.assertRaises(PermissionError):
            export_logs_csv(self.doctor, db_path=self.db_path)

        # Receptionist cannot export patients or logs
        with self.assertRaises(PermissionError):
            export_patients_csv(self.receptionist, mode="anonymized", db_path=self.db_path)
        with self.assertRaises(PermissionError):
            export_logs_csv(self.receptionist, db_path=self.db_path)

    def test_activity_summary_and_db_health(self) -> None:
        self.assertTrue(check_db_health(self.db_path))
        summary = get_activity_summary(self.db_path)
        self.assertFalse(summary["actions_per_day"].empty)
        self.assertFalse(summary["actions_by_type"].empty)
        self.assertFalse(summary["actions_by_role"].empty)
        self.assertIn("login", set(summary["actions_by_type"]["action"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
