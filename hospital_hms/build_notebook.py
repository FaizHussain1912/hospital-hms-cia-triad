"""
build_notebook.py
Builds Assignment4.ipynb with clear step-by-step markdown documentation,
executable Python code cells demonstrating Confidentiality, Integrity,
Availability, and GDPR features, and executes each code cell to embed
verified outputs directly inside the notebook.
"""

import io
import json
from pathlib import Path
import sys
import traceback
from contextlib import redirect_stdout, redirect_stderr


CELLS_SPEC = [
    (
        "markdown",
        "# Information Security (CS-3002) — Assignment #4\n"
        "## GDPR-Compliant Mini Hospital Management System Implementing the CIA Triad\n\n"
        "This notebook demonstrates the complete backend and security pipeline of the Hospital Management System:\n"
        "1. **Database Initialization & Seeding** (`users`, `patients`, `logs` with SQLite constraints)\n"
        "2. **Confidentiality** (Salted PBKDF2-SHA256 hashing, Data Masking, RBAC, Fernet Reversible Encryption)\n"
        "3. **Integrity** (Automatic Audit Logging, Input Validation, Unauthorized Access Blocking)\n"
        "4. **Availability** (Error Handling, CSV Backup/Export, DB Health Check)\n"
        "5. **GDPR Compliance & Bonus Features** (Data Retention Timer, Right-to-Erasure Purge, Real-Time Activity Summary)\n"
        "6. **Automated Test Suite Verification** (17 Unit & Integration Tests)\n\n"
        "> **To launch the interactive Streamlit Dashboard:** run `streamlit run hospital_hms/app.py`",
    ),
    (
        "markdown",
        "### Step 1: Import Project Modules & Initialize SQLite Database\n"
        "We add `hospital_hms/` to `sys.path`, initialize a clean demonstration database, seed default users (`admin`, `Dr. Bob`, `Alice_recep`), and seed 5 sample patients.",
    ),
    (
        "code",
        "from pathlib import Path\n"
        "import sys\n"
        "import pandas as pd\n\n"
        "PROJECT_DIR = Path('hospital_hms').resolve()\n"
        "if str(PROJECT_DIR) not in sys.path:\n"
        "    sys.path.insert(0, str(PROJECT_DIR))\n\n"
        "from database import setup_database\n"
        "from auth import authenticate_user, logout_user\n"
        "from patients import (\n"
        "    seed_sample_patients, add_patient, update_patient,\n"
        "    anonymize_patients, get_patients_raw, get_patients_anonymized,\n"
        "    get_patient_directory_for_receptionist, decrypt_patient_record\n"
        ")\n"
        "from gdpr_utils import (\n"
        "    enrich_with_retention, export_patients_csv, export_logs_csv,\n"
        "    get_activity_summary, check_db_health\n"
        ")\n"
        "from logger import get_logs\n\n"
        "DB_PATH = PROJECT_DIR / 'hospital.db'\n"
        "setup_database(DB_PATH)\n"
        "seeded = seed_sample_patients(DB_PATH)\n"
        "print(f'Database initialized at: {DB_PATH}')\n"
        "print(f'DB Health Online: {check_db_health(DB_PATH)} | Newly seeded patients: {seeded}')",
    ),
    (
        "markdown",
        "### Step 2: Confidentiality — Authentication & Role-Based Access Control (RBAC)\n"
        "We authenticate all three hospital roles (`admin`, `Dr. Bob`, `Alice_recep`) and also demonstrate that a failed login attempt is rejected and automatically recorded in the audit log.",
    ),
    (
        "code",
        "admin = authenticate_user('admin', 'admin123', db_path=DB_PATH)\n"
        "doctor = authenticate_user('Dr. Bob', 'doc123', db_path=DB_PATH)\n"
        "receptionist = authenticate_user('Alice_recep', 'rec123', db_path=DB_PATH)\n"
        "invalid = authenticate_user('admin', 'wrong_password', db_path=DB_PATH)\n\n"
        "print('Admin session:', admin)\n"
        "print('Doctor session:', doctor)\n"
        "print('Receptionist session:', receptionist)\n"
        "print('Invalid login result:', invalid)",
    ),
    (
        "markdown",
        "### Step 3: Confidentiality — Data Masking & Fernet Reversible Encryption\n"
        "Admin triggers batch anonymization (`Name -> ANON_XXXX`, `Contact -> XXX-XXX-4592`, plus Fernet symmetric encryption). "
        "We then verify:\n"
        "- **Doctor** sees ONLY anonymized records (zero raw PII).\n"
        "- **Receptionist** sees ONLY non-sensitive metadata and is blocked (`PermissionError`) from viewing sensitive/masked data.\n"
        "- **Admin** can reversibly decrypt any Fernet-encrypted patient record.",
    ),
    (
        "code",
        "count = anonymize_patients(admin, db_path=DB_PATH)\n"
        "print(f'Anonymized & Fernet-encrypted {count} patient record(s).\\n')\n\n"
        "print('--- Doctor View (Anonymized Only) ---')\n"
        "doc_view = get_patients_anonymized(doctor, db_path=DB_PATH)\n"
        "print(pd.DataFrame(doc_view)[['patient_id', 'anonymized_name', 'anonymized_contact', 'diagnosis']].head(3).to_string(index=False))\n\n"
        "print('\\n--- Admin Fernet Reversible Decryption (Patient ID=1) ---')\n"
        "print(decrypt_patient_record(admin, 1, db_path=DB_PATH))\n\n"
        "print('\\n--- RBAC Enforcement Check (Receptionist requesting raw data) ---')\n"
        "try:\n"
        "    get_patients_raw(receptionist, db_path=DB_PATH)\n"
        "except PermissionError as err:\n"
        "    print('Blocked as expected:', err)",
    ),
    (
        "markdown",
        "### Step 4: Integrity, Availability & GDPR Lifecycle\n"
        "Here we inspect:\n"
        "- **GDPR Data Retention Timer** (expiry date & days remaining per record)\n"
        "- **Integrity Audit Log** (recent timestamped user actions)\n"
        "- **Availability CSV Export** (ready for disaster recovery backup)\n"
        "- **Real-Time Activity Summary** (actions by type)",
    ),
    (
        "code",
        "raw_records = get_patients_raw(admin, db_path=DB_PATH, log_view=False)\n"
        "enriched = enrich_with_retention(raw_records)\n"
        "print('--- GDPR Retention Status ---')\n"
        "print(pd.DataFrame(enriched)[['patient_id', 'anonymized_name', 'expiry_date', 'days_remaining', 'retention_status']].head(3).to_string(index=False))\n\n"
        "csv_backup = export_patients_csv(admin, mode='anonymized', db_path=DB_PATH)\n"
        "print('\\n--- CSV Backup Preview (First 3 Lines) ---')\n"
        "print('\\n'.join(csv_backup.strip().splitlines()[:3]))\n\n"
        "summary = get_activity_summary(DB_PATH)\n"
        "print('\\n--- Activity Breakdown by Action Type ---')\n"
        "print(summary['actions_by_type'].to_string(index=False))",
    ),
    (
        "markdown",
        "### Step 5: Run Automated Unit & Integration Test Suite\n"
        "Executes all 17 tests across `test_day1.py`, `test_day2.py`, and `test_day3.py` to verify Confidentiality, Integrity, Availability, RBAC, and GDPR logic.",
    ),
    (
        "code",
        "import unittest\n\n"
        "loader = unittest.TestLoader()\n"
        "suite = loader.discover(start_dir=str(PROJECT_DIR / 'tests'))\n"
        "runner = unittest.TextTestRunner(verbosity=2)\n"
        "result = runner.run(suite)\n"
        "assert result.wasSuccessful(), 'One or more tests failed!'",
    ),
]


def build_and_execute_notebook(output_path: Path) -> None:
    cells = []
    exec_globals: dict = {}
    exec_count = 1

    for cell_type, source in CELLS_SPEC:
        lines = [line + "\n" for line in source.splitlines()]
        if lines:
            lines[-1] = lines[-1].rstrip("\n")

        if cell_type == "markdown":
            cells.append(
                {
                    "cell_type": "markdown",
                    "metadata": {},
                    "source": lines,
                }
            )
        else:
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            outputs = []
            try:
                with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                    exec(compile(source, f"<cell {exec_count}>", "exec"), exec_globals)
            except Exception:
                tb = traceback.format_exc()
                raise RuntimeError(f"Notebook cell {exec_count} failed:\n{tb}")

            out_text = stdout_buf.getvalue()
            err_text = stderr_buf.getvalue()
            if out_text:
                outputs.append(
                    {
                        "name": "stdout",
                        "output_type": "stream",
                        "text": out_text.splitlines(keepends=True),
                    }
                )
            if err_text:
                outputs.append(
                    {
                        "name": "stderr",
                        "output_type": "stream",
                        "text": err_text.splitlines(keepends=True),
                    }
                )

            cells.append(
                {
                    "cell_type": "code",
                    "execution_count": exec_count,
                    "metadata": {},
                    "outputs": outputs,
                    "source": lines,
                }
            )
            exec_count += 1

    notebook = {
        "cells": cells,
        "metadata": {
            "kernelspec": {
                "display_name": "Python 3",
                "language": "python",
                "name": "python3",
            },
            "language_info": {
                "name": "python",
                "version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
            },
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }

    output_path.write_text(json.dumps(notebook, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Notebook built and executed successfully: {output_path}")


if __name__ == "__main__":
    out_nb = Path(__file__).resolve().parent.parent / "Assignment4.ipynb"
    build_and_execute_notebook(out_nb)
