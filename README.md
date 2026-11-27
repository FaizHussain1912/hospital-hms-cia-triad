# GDPR-Compliant Mini Hospital Management System (CIA Triad)

A privacy-centric Hospital Management Dashboard built with **Python**, **Streamlit**, and **SQLite** for **Information Security (CS-3002) — Assignment #4**.

## Key Features

### Confidentiality (Privacy & Access Control)
- **Salted Password Hashing:** PBKDF2-HMAC-SHA256 (100,000 iterations) with constant-time verification.
- **Role-Based Access Control (RBAC):**
  - **Admin (`admin` / `admin123`):** Full access to raw & anonymized data, batch anonymization, Fernet decryption, audit logs, analytics, and CSV backups.
  - **Doctor (`Dr. Bob` / `doc123`):** Access to strictly anonymized patient records (`ANON_XXXX`, `XXX-XXX-4592`) and anonymized CSV export.
  - **Receptionist (`Alice_recep` / `rec123`):** Add/edit patient records with zero visibility into sensitive or masked data.
- **Reversible Fernet Encryption:** Symmetric AES-128-CBC + HMAC encryption via `cryptography.fernet`.

### Integrity (Accuracy & Accountability)
- **Integrity Audit Log:** Automatically logs `login`, `failed_login`, `logout`, `view`, `add`, `update`, `anonymization`, `decrypt`, `export`, `gdpr_consent`, `gdpr_purge`, and `unauthorized_access`.
- **Database Constraints & Validation:** SQLite `CHECK`, `UNIQUE`, and `FOREIGN KEY` constraints plus backend input validation.

### Availability & GDPR Compliance
- **GDPR User Consent Banner** before authentication.
- **GDPR Data Retention Timer** (`Active`, `Expiring Soon`, `Expired`) with Admin Right-to-Erasure purge.
- **CSV Backup/Export**, live DB health check, system uptime, and last synchronization timestamp.
- **Real-Time Activity Analytics** graphs (actions per day & breakdown by type).

## Quick Start

```bash
pip install -r hospital_hms/requirements.txt
streamlit run hospital_hms/app.py
```

## Run Tests

```bash
python -m unittest discover -s hospital_hms/tests -v
```
