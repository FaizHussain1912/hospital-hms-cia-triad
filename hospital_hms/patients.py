"""
patients.py
RBAC-enforced Patient Data Service:
- Input validation & integrity enforcement
- Role-Based Access Control (Admin / Doctor / Receptionist)
- Data masking & Fernet reversible anonymization
- Automatic audit logging for every operation
"""

from datetime import datetime, timezone
from pathlib import Path
import re
import sqlite3
from typing import Any, Iterable, Optional

from database import DEFAULT_DB_PATH, get_connection
from logger import log_action
from security import (
    DEFAULT_KEY_PATH,
    decrypt_value,
    encrypt_value,
    mask_contact,
    mask_diagnosis,
    mask_name,
)


SAMPLE_PATIENTS = [
    ("Ayesha Khan", "0300-555-4592", "Type 2 Diabetes"),
    ("Bilal Ahmed", "0321-444-8821", "Hypertension"),
    ("Sana Tariq", "0333-112-7745", "Seasonal Asthma"),
    ("Usman Raza", "0345-987-3310", "Migraine Disorder"),
    ("Hina Malik", "0301-776-9043", "Iron Deficiency Anemia"),
]


def _require_role(
    user: Optional[dict[str, Any]],
    allowed_roles: Iterable[str],
    attempted_action: str,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> None:
    """Enforce RBAC at the backend layer and log unauthorized attempts."""
    allowed = set(allowed_roles)
    if not user or user.get("role") not in allowed:
        log_action(
            user_id=user.get("user_id") if user else None,
            role=user.get("role", "anonymous") if user else "anonymous",
            action="unauthorized_access",
            details=f"Denied '{attempted_action}' for role '{user.get('role') if user else 'none'}'",
            db_path=db_path,
        )
        raise PermissionError(
            f"Access denied: role '{user.get('role') if user else 'none'}' "
            f"is not permitted to perform '{attempted_action}'."
        )


def validate_patient_input(name: str, contact: str, diagnosis: str, retention_days: int = 90) -> tuple[str, str, str, int]:
    """Validate and sanitize patient fields before database writes."""
    clean_name = (name or "").strip()
    clean_contact = (contact or "").strip()
    clean_diagnosis = (diagnosis or "").strip()

    if len(clean_name) < 2:
        raise ValueError("Patient name must be at least 2 characters long.")

    digits = re.sub(r"\D", "", clean_contact)
    if len(digits) < 7 or len(digits) > 15:
        raise ValueError("Contact number must contain between 7 and 15 digits.")

    if len(clean_diagnosis) < 2:
        raise ValueError("Diagnosis must be at least 2 characters long.")

    if not isinstance(retention_days, int) or retention_days <= 0 or retention_days > 3650:
        raise ValueError("Retention days must be an integer between 1 and 3650.")

    return clean_name, clean_contact, clean_diagnosis, retention_days


def seed_sample_patients(db_path: Path | str = DEFAULT_DB_PATH) -> int:
    """Insert sample patient records if the patients table is currently empty."""
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = get_connection(db_path)
        count = conn.execute("SELECT COUNT(*) AS c FROM patients").fetchone()["c"]
        if count > 0:
            return 0

        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        for name, contact, diagnosis in SAMPLE_PATIENTS:
            conn.execute(
                """
                INSERT INTO patients (name, contact, diagnosis, date_added, retention_days)
                VALUES (?, ?, ?, ?, 90)
                """,
                (name, contact, diagnosis, now_str),
            )
        conn.commit()
        return len(SAMPLE_PATIENTS)
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to seed sample patients: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()


def add_patient(
    user: dict[str, Any],
    name: str,
    contact: str,
    diagnosis: str,
    retention_days: int = 90,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> int:
    """
    Add a new patient record.
    Allowed roles: Admin, Receptionist.
    """
    _require_role(user, {"admin", "receptionist"}, "add_patient", db_path=db_path)
    clean_name, clean_contact, clean_diagnosis, clean_retention = validate_patient_input(
        name, contact, diagnosis, retention_days
    )

    conn: Optional[sqlite3.Connection] = None
    try:
        conn = get_connection(db_path)
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        cursor = conn.execute(
            """
            INSERT INTO patients (name, contact, diagnosis, date_added, retention_days)
            VALUES (?, ?, ?, ?, ?)
            """,
            (clean_name, clean_contact, clean_diagnosis, now_str, clean_retention),
        )
        patient_id = int(cursor.lastrowid)
        conn.commit()
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to add patient: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()

    log_action(
        user_id=user["user_id"],
        role=user["role"],
        action="add",
        details=f"Added patient record ID={patient_id}",
        db_path=db_path,
    )
    return patient_id


def update_patient(
    user: dict[str, Any],
    patient_id: int,
    name: str,
    contact: str,
    diagnosis: str,
    retention_days: int = 90,
    db_path: Path | str = DEFAULT_DB_PATH,
    key_path: Path | str = DEFAULT_KEY_PATH,
) -> bool:
    """
    Update an existing patient record.
    If the record was already anonymized, re-masks and re-encrypts updated fields.
    Allowed roles: Admin, Receptionist.
    """
    _require_role(user, {"admin", "receptionist"}, "update_patient", db_path=db_path)
    clean_name, clean_contact, clean_diagnosis, clean_retention = validate_patient_input(
        name, contact, diagnosis, retention_days
    )

    conn: Optional[sqlite3.Connection] = None
    try:
        conn = get_connection(db_path)
        existing = conn.execute(
            "SELECT patient_id, is_anonymized FROM patients WHERE patient_id = ?",
            (patient_id,),
        ).fetchone()
        if existing is None:
            return False

        if existing["is_anonymized"] == 1:
            anon_name = mask_name(clean_name, patient_id=patient_id)
            anon_contact = mask_contact(clean_contact)
            enc_name = encrypt_value(clean_name, key_path=key_path)
            enc_contact = encrypt_value(clean_contact, key_path=key_path)
            enc_diag = encrypt_value(clean_diagnosis, key_path=key_path)
            conn.execute(
                """
                UPDATE patients
                SET name = ?, contact = ?, diagnosis = ?,
                    anonymized_name = ?, anonymized_contact = ?,
                    encrypted_name = ?, encrypted_contact = ?, encrypted_diagnosis = ?,
                    retention_days = ?
                WHERE patient_id = ?
                """,
                (
                    clean_name,
                    clean_contact,
                    clean_diagnosis,
                    anon_name,
                    anon_contact,
                    enc_name,
                    enc_contact,
                    enc_diag,
                    clean_retention,
                    patient_id,
                ),
            )
        else:
            conn.execute(
                """
                UPDATE patients
                SET name = ?, contact = ?, diagnosis = ?, retention_days = ?
                WHERE patient_id = ?
                """,
                (clean_name, clean_contact, clean_diagnosis, clean_retention, patient_id),
            )
        conn.commit()
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to update patient: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()

    log_action(
        user_id=user["user_id"],
        role=user["role"],
        action="update",
        details=f"Updated patient record ID={patient_id}",
        db_path=db_path,
    )
    return True


def anonymize_patients(
    user: dict[str, Any],
    patient_id: Optional[int] = None,
    db_path: Path | str = DEFAULT_DB_PATH,
    key_path: Path | str = DEFAULT_KEY_PATH,
) -> int:
    """
    Mask sensitive identifiers (Name -> ANON_XXXX, Contact -> XXX-XXX-4592)
    and Fernet-encrypt name, contact, and diagnosis for reversible anonymization.
    Allowed roles: Admin only.
    Returns count of anonymized records.
    """
    _require_role(user, {"admin"}, "anonymize_patients", db_path=db_path)

    conn: Optional[sqlite3.Connection] = None
    updated_count = 0
    try:
        conn = get_connection(db_path)
        if patient_id is not None:
            rows = conn.execute(
                "SELECT patient_id, name, contact, diagnosis FROM patients WHERE patient_id = ?",
                (patient_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT patient_id, name, contact, diagnosis FROM patients"
            ).fetchall()

        for row in rows:
            pid = row["patient_id"]
            anon_name = mask_name(row["name"], patient_id=pid)
            anon_contact = mask_contact(row["contact"])
            enc_name = encrypt_value(row["name"], key_path=key_path)
            enc_contact = encrypt_value(row["contact"], key_path=key_path)
            enc_diag = encrypt_value(row["diagnosis"], key_path=key_path)

            conn.execute(
                """
                UPDATE patients
                SET anonymized_name = ?,
                    anonymized_contact = ?,
                    encrypted_name = ?,
                    encrypted_contact = ?,
                    encrypted_diagnosis = ?,
                    is_anonymized = 1
                WHERE patient_id = ?
                """,
                (anon_name, anon_contact, enc_name, enc_contact, enc_diag, pid),
            )
            updated_count += 1

        conn.commit()
    except sqlite3.Error as exc:
        raise RuntimeError(f"Anonymization failed: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()

    scope = f"patient ID={patient_id}" if patient_id is not None else f"{updated_count} patient(s)"
    log_action(
        user_id=user["user_id"],
        role=user["role"],
        action="anonymization",
        details=f"Anonymized & Fernet-encrypted {scope}",
        db_path=db_path,
    )
    return updated_count


def get_patients_raw(
    user: dict[str, Any],
    db_path: Path | str = DEFAULT_DB_PATH,
    log_view: bool = True,
) -> list[dict[str, Any]]:
    """
    Retrieve full raw + anonymized patient records.
    Allowed roles: Admin only.
    """
    _require_role(user, {"admin"}, "view_raw_patients", db_path=db_path)

    conn: Optional[sqlite3.Connection] = None
    try:
        conn = get_connection(db_path)
        rows = conn.execute(
            """
            SELECT patient_id, name, contact, diagnosis,
                   anonymized_name, anonymized_contact,
                   encrypted_name, encrypted_contact, encrypted_diagnosis,
                   is_anonymized, date_added, retention_days
            FROM patients
            ORDER BY patient_id ASC
            """
        ).fetchall()
        records = [dict(r) for r in rows]
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to retrieve raw patient records: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()

    if log_view:
        log_action(
            user_id=user["user_id"],
            role=user["role"],
            action="view",
            details=f"Admin viewed {len(records)} raw patient record(s)",
            db_path=db_path,
        )
    return records


def get_patients_anonymized(
    user: dict[str, Any],
    db_path: Path | str = DEFAULT_DB_PATH,
    log_view: bool = True,
) -> list[dict[str, Any]]:
    """
    Retrieve ONLY anonymized/masked patient data (zero raw PII exposed).
    Allowed roles: Admin, Doctor.
    """
    _require_role(user, {"admin", "doctor"}, "view_anonymized_patients", db_path=db_path)

    conn: Optional[sqlite3.Connection] = None
    try:
        conn = get_connection(db_path)
        rows = conn.execute(
            """
            SELECT patient_id, name, contact, diagnosis,
                   anonymized_name, anonymized_contact,
                   is_anonymized, date_added, retention_days
            FROM patients
            ORDER BY patient_id ASC
            """
        ).fetchall()

        safe_records: list[dict[str, Any]] = []
        for row in rows:
            pid = row["patient_id"]
            # Always guarantee masked identifiers even if Admin hasn't run batch anonymization yet
            anon_name = row["anonymized_name"] or mask_name(row["name"], patient_id=pid)
            anon_contact = row["anonymized_contact"] or mask_contact(row["contact"])
            safe_records.append(
                {
                    "patient_id": pid,
                    "anonymized_name": anon_name,
                    "anonymized_contact": anon_contact,
                    "diagnosis": row["diagnosis"],
                    "masked_diagnosis": mask_diagnosis(row["diagnosis"]),
                    "anonymization_status": "Encrypted & Masked" if row["is_anonymized"] else "Masked On-the-Fly",
                    "date_added": row["date_added"],
                    "retention_days": row["retention_days"],
                }
            )
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to retrieve anonymized records: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()

    if log_view:
        log_action(
            user_id=user["user_id"],
            role=user["role"],
            action="view",
            details=f"{user['role'].title()} viewed {len(safe_records)} anonymized patient record(s)",
            db_path=db_path,
        )
    return safe_records


def get_patient_directory_for_receptionist(
    user: dict[str, Any],
    db_path: Path | str = DEFAULT_DB_PATH,
) -> list[dict[str, Any]]:
    """
    Return non-sensitive metadata (ID, date_added, retention_days) ONLY so
    Receptionists can select a record to update without viewing sensitive or masked data.
    Allowed roles: Admin, Receptionist.
    """
    _require_role(user, {"admin", "receptionist"}, "list_patient_ids", db_path=db_path)

    conn: Optional[sqlite3.Connection] = None
    try:
        conn = get_connection(db_path)
        rows = conn.execute(
            """
            SELECT patient_id, date_added, retention_days, is_anonymized
            FROM patients
            ORDER BY patient_id ASC
            """
        ).fetchall()
        return [
            {
                "patient_id": r["patient_id"],
                "date_added": r["date_added"],
                "retention_days": r["retention_days"],
                "status": "Protected" if r["is_anonymized"] else "Pending Anonymization",
            }
            for r in rows
        ]
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to retrieve patient directory: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()


def decrypt_patient_record(
    user: dict[str, Any],
    patient_id: int,
    db_path: Path | str = DEFAULT_DB_PATH,
    key_path: Path | str = DEFAULT_KEY_PATH,
) -> dict[str, Any]:
    """
    Reversibly decrypt a Fernet-encrypted patient record.
    Allowed roles: Admin only.
    """
    _require_role(user, {"admin"}, "decrypt_patient", db_path=db_path)

    conn: Optional[sqlite3.Connection] = None
    try:
        conn = get_connection(db_path)
        row = conn.execute(
            """
            SELECT patient_id, encrypted_name, encrypted_contact, encrypted_diagnosis, is_anonymized
            FROM patients
            WHERE patient_id = ?
            """,
            (patient_id,),
        ).fetchone()
    except sqlite3.Error as exc:
        raise RuntimeError(f"Database error during decryption: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()

    if row is None:
        raise ValueError(f"Patient ID {patient_id} not found.")
    if row["is_anonymized"] != 1 or not row["encrypted_name"]:
        raise ValueError(f"Patient ID {patient_id} has not been Fernet-encrypted yet.")

    decrypted = {
        "patient_id": row["patient_id"],
        "decrypted_name": decrypt_value(row["encrypted_name"], key_path=key_path),
        "decrypted_contact": decrypt_value(row["encrypted_contact"], key_path=key_path),
        "decrypted_diagnosis": decrypt_value(row["encrypted_diagnosis"], key_path=key_path),
    }

    log_action(
        user_id=user["user_id"],
        role=user["role"],
        action="decrypt",
        details=f"Admin reversibly decrypted patient ID={patient_id} via Fernet",
        db_path=db_path,
    )
    return decrypted
