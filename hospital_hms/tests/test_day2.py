"""
test_day2.py
Unit, RBAC, encryption, and Streamlit UI tests for Day 2:
- Data masking (name, contact, diagnosis)
- Fernet reversible encryption & tampering detection
- Input validation
- Backend RBAC enforcement (Admin, Doctor, Receptionist) + unauthorized_access logging
- Anonymization + update re-encryption + Admin decryption
"""

from pathlib import Path
import sys
import tempfile
import unittest

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from auth import authenticate_user
from database import setup_database
from logger import get_logs
from patients import (
    add_patient,
    anonymize_patients,
    decrypt_patient_record,
    get_patient_directory_for_receptionist,
    get_patients_anonymized,
    get_patients_raw,
    seed_sample_patients,
    update_patient,
)
from security import (
    decrypt_value,
    encrypt_value,
    load_or_create_fernet_key,
    mask_contact,
    mask_diagnosis,
    mask_name,
)


class TestDay2ConfidentialityAndRBAC(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_hospital.db"
        self.key_path = Path(self.temp_dir.name) / ".test_fernet.key"
        setup_database(self.db_path)

        self.admin = authenticate_user("admin", "admin123", db_path=self.db_path)
        self.doctor = authenticate_user("Dr. Bob", "doc123", db_path=self.db_path)
        self.receptionist = authenticate_user("Alice_recep", "rec123", db_path=self.db_path)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_data_masking_formats(self) -> None:
        self.assertEqual(mask_name("Ayesha Khan", patient_id=21), "ANON_1021")
        self.assertTrue(mask_name("Ayesha Khan").startswith("ANON_"))
        self.assertEqual(mask_contact("0300-555-4592"), "XXX-XXX-4592")
        self.assertEqual(mask_contact("123"), "XXX-XXX-XXXX")
        self.assertTrue(mask_diagnosis("Hypertension").startswith("DIAG_"))

    def test_fernet_encrypt_decrypt_roundtrip_and_tamper(self) -> None:
        key = load_or_create_fernet_key(self.key_path)
        token = encrypt_value("Sensitive Medical Note", key=key)
        self.assertNotEqual(token, "Sensitive Medical Note")
        self.assertEqual(decrypt_value(token, key=key), "Sensitive Medical Note")

        # Tampered token must raise ValueError
        with self.assertRaises(ValueError):
            decrypt_value(token[:-4] + "AAAA", key=key)

    def test_input_validation(self) -> None:
        with self.assertRaises(ValueError):
            add_patient(self.receptionist, "A", "0300-123-4567", "Flu", db_path=self.db_path)
        with self.assertRaises(ValueError):
            add_patient(self.receptionist, "Ali Raza", "123", "Flu", db_path=self.db_path)
        with self.assertRaises(ValueError):
            add_patient(self.receptionist, "Ali Raza", "0300-123-4567", "", db_path=self.db_path)
        with self.assertRaises(ValueError):
            add_patient(self.receptionist, "Ali Raza", "0300-123-4567", "Flu", retention_days=0, db_path=self.db_path)

    def test_rbac_doctor_restrictions(self) -> None:
        seed_sample_patients(self.db_path)

        # Doctor CAN view anonymized data (no raw name or contact keys present)
        anon = get_patients_anonymized(self.doctor, db_path=self.db_path)
        self.assertEqual(len(anon), 5)
        self.assertNotIn("name", anon[0])
        self.assertNotIn("contact", anon[0])
        self.assertEqual(anon[0]["anonymized_name"], "ANON_1001")

        # Doctor CANNOT view raw data, add patients, or anonymize
        with self.assertRaises(PermissionError):
            get_patients_raw(self.doctor, db_path=self.db_path)
        with self.assertRaises(PermissionError):
            add_patient(self.doctor, "Test User", "0300-111-2222", "Cold", db_path=self.db_path)
        with self.assertRaises(PermissionError):
            anonymize_patients(self.doctor, db_path=self.db_path, key_path=self.key_path)

        # Verify unauthorized attempts were logged
        unauth_logs = get_logs(action_filter="unauthorized_access", db_path=self.db_path)
        self.assertEqual(len(unauth_logs), 3)

    def test_rbac_receptionist_restrictions(self) -> None:
        # Receptionist CAN add and edit records
        pid = add_patient(
            self.receptionist, "Zainab Fatima", "0300-123-4567", "Viral Fever", db_path=self.db_path
        )
        self.assertGreater(pid, 0)

        updated = update_patient(
            self.receptionist,
            pid,
            "Zainab Fatima",
            "0300-123-9999",
            "Recovered",
            db_path=self.db_path,
            key_path=self.key_path,
        )
        self.assertTrue(updated)

        # Receptionist CAN view non-sensitive directory only (no name/contact/diagnosis/masked data)
        directory = get_patient_directory_for_receptionist(self.receptionist, db_path=self.db_path)
        self.assertEqual(len(directory), 1)
        self.assertNotIn("name", directory[0])
        self.assertNotIn("anonymized_name", directory[0])
        self.assertNotIn("diagnosis", directory[0])

        # Receptionist CANNOT view raw or anonymized patient data or decrypt
        with self.assertRaises(PermissionError):
            get_patients_raw(self.receptionist, db_path=self.db_path)
        with self.assertRaises(PermissionError):
            get_patients_anonymized(self.receptionist, db_path=self.db_path)
        with self.assertRaises(PermissionError):
            decrypt_patient_record(self.receptionist, pid, db_path=self.db_path, key_path=self.key_path)

    def test_admin_anonymize_decrypt_and_update_reencrypts(self) -> None:
        pid = add_patient(
            self.admin, "Hamza Ali", "0321-999-4592", "Asthma", db_path=self.db_path
        )
        count = anonymize_patients(self.admin, db_path=self.db_path, key_path=self.key_path)
        self.assertEqual(count, 1)

        raw = get_patients_raw(self.admin, db_path=self.db_path)
        self.assertEqual(raw[0]["anonymized_name"], f"ANON_{1000 + pid}")
        self.assertEqual(raw[0]["anonymized_contact"], "XXX-XXX-4592")
        self.assertEqual(raw[0]["is_anonymized"], 1)

        decrypted = decrypt_patient_record(self.admin, pid, db_path=self.db_path, key_path=self.key_path)
        self.assertEqual(decrypted["decrypted_name"], "Hamza Ali")
        self.assertEqual(decrypted["decrypted_contact"], "0321-999-4592")
        self.assertEqual(decrypted["decrypted_diagnosis"], "Asthma")

        # Update an already-anonymized record and verify Fernet ciphertext updates too
        update_patient(
            self.receptionist,
            pid,
            "Hamza Ali Khan",
            "0321-999-1111",
            "Mild Asthma",
            db_path=self.db_path,
            key_path=self.key_path,
        )
        decrypted_after = decrypt_patient_record(self.admin, pid, db_path=self.db_path, key_path=self.key_path)
        self.assertEqual(decrypted_after["decrypted_name"], "Hamza Ali Khan")
        self.assertEqual(decrypted_after["decrypted_contact"], "0321-999-1111")
        self.assertEqual(decrypted_after["decrypted_diagnosis"], "Mild Asthma")


if __name__ == "__main__":
    unittest.main(verbosity=2)
