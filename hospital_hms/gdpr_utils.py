"""
gdpr_utils.py
GDPR Compliance, Availability (CSV Backup/Export), and Real-Time Activity Analytics:
- Data Retention Timer (Storage Limitation / Right to Erasure)
- RBAC-enforced CSV Export for Patients & Audit Logs
- Activity Graph Data Aggregations (actions per day, by role, by action type)
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
from typing import Any, Optional

import pandas as pd

from database import DEFAULT_DB_PATH, get_connection
from logger import get_logs, log_action
from patients import _require_role, get_patients_anonymized, get_patients_raw


# ---------------------------------------------------------------------------
# GDPR Data Retention Timer
# ---------------------------------------------------------------------------

def parse_utc_timestamp(ts_str: str) -> datetime:
    """Parse 'YYYY-MM-DD HH:MM:SS UTC' into a timezone-aware UTC datetime."""
    clean = (ts_str or "").replace(" UTC", "").strip()
    dt = datetime.strptime(clean, "%Y-%m-%d %H:%M:%S")
    return dt.replace(tzinfo=timezone.utc)


def compute_retention_status(
    date_added: str,
    retention_days: int,
    now: Optional[datetime] = None,
) -> dict[str, Any]:
    """
    Calculate GDPR data retention expiry date, days remaining, and status.
    Statuses: 'Active', 'Expiring Soon' (<= 7 days), 'Expired' (<= 0 days).
    """
    current = now if now is not None else datetime.now(timezone.utc)
    added_dt = parse_utc_timestamp(date_added)
    expiry_dt = added_dt + timedelta(days=int(retention_days))
    delta_days = (expiry_dt - current).days

    if delta_days <= 0:
        status = "Expired"
    elif delta_days <= 7:
        status = "Expiring Soon"
    else:
        status = "Active"

    return {
        "expiry_date": expiry_dt.strftime("%Y-%m-%d"),
        "days_remaining": max(delta_days, 0),
        "is_expired": delta_days <= 0,
        "retention_status": status,
    }


def enrich_with_retention(
    records: list[dict[str, Any]],
    now: Optional[datetime] = None,
) -> list[dict[str, Any]]:
    """Attach GDPR retention countdown fields to a list of patient record dicts."""
    enriched: list[dict[str, Any]] = []
    for rec in records:
        info = compute_retention_status(
            rec["date_added"], rec.get("retention_days", 90), now=now
        )
        merged = dict(rec)
        merged["expiry_date"] = info["expiry_date"]
        merged["days_remaining"] = info["days_remaining"]
        merged["retention_status"] = info["retention_status"]
        enriched.append(merged)
    return enriched


def purge_expired_patients(
    user: dict[str, Any],
    db_path: Path | str = DEFAULT_DB_PATH,
    now: Optional[datetime] = None,
) -> int:
    """
    Delete patient records whose GDPR retention period has expired.
    Allowed roles: Admin only.
    Returns the number of deleted records.
    """
    _require_role(user, {"admin"}, "purge_expired_patients", db_path=db_path)

    conn: Optional[sqlite3.Connection] = None
    deleted_ids: list[int] = []
    try:
        conn = get_connection(db_path)
        rows = conn.execute(
            "SELECT patient_id, date_added, retention_days FROM patients"
        ).fetchall()

        for row in rows:
            info = compute_retention_status(
                row["date_added"], row["retention_days"], now=now
            )
            if info["is_expired"]:
                deleted_ids.append(row["patient_id"])

        if deleted_ids:
            placeholders = ",".join("?" for _ in deleted_ids)
            conn.execute(
                f"DELETE FROM patients WHERE patient_id IN ({placeholders})",
                deleted_ids,
            )
            conn.commit()
    except sqlite3.Error as exc:
        raise RuntimeError(f"Failed to purge expired patients: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()

    if deleted_ids:
        log_action(
            user_id=user["user_id"],
            role=user["role"],
            action="gdpr_purge",
            details=f"Purged {len(deleted_ids)} expired patient record(s): IDs={deleted_ids}",
            db_path=db_path,
        )
    return len(deleted_ids)


# ---------------------------------------------------------------------------
# Availability: CSV Backup / Export
# ---------------------------------------------------------------------------

def export_patients_csv(
    user: dict[str, Any],
    mode: str = "anonymized",
    db_path: Path | str = DEFAULT_DB_PATH,
) -> str:
    """
    Export patient records to CSV string for recovery/backup.
    - Admin can export 'anonymized' or 'raw'.
    - Doctor can export 'anonymized' only.
    - Receptionist is denied.
    """
    if mode == "raw":
        _require_role(user, {"admin"}, "export_raw_patients_csv", db_path=db_path)
        records = get_patients_raw(user, db_path=db_path, log_view=False)
        cols = [
            "patient_id",
            "name",
            "contact",
            "diagnosis",
            "anonymized_name",
            "anonymized_contact",
            "is_anonymized",
            "date_added",
            "retention_days",
        ]
    else:
        _require_role(user, {"admin", "doctor"}, "export_anonymized_patients_csv", db_path=db_path)
        records = get_patients_anonymized(user, db_path=db_path, log_view=False)
        cols = [
            "patient_id",
            "anonymized_name",
            "anonymized_contact",
            "diagnosis",
            "anonymization_status",
            "date_added",
            "retention_days",
        ]

    df = pd.DataFrame(records, columns=cols) if records else pd.DataFrame(columns=cols)
    csv_data = df.to_csv(index=False)

    log_action(
        user_id=user["user_id"],
        role=user["role"],
        action="export",
        details=f"Exported {len(records)} patient record(s) as CSV (mode={mode})",
        db_path=db_path,
    )
    return csv_data


def export_logs_csv(
    user: dict[str, Any],
    limit: int = 1000,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> str:
    """
    Export Integrity Audit Logs to CSV string.
    Allowed roles: Admin only.
    """
    _require_role(user, {"admin"}, "export_logs_csv", db_path=db_path)
    logs = get_logs(limit=limit, db_path=db_path)
    cols = ["log_id", "user_id", "role", "action", "timestamp", "details"]
    df = pd.DataFrame(logs, columns=cols) if logs else pd.DataFrame(columns=cols)
    csv_data = df.to_csv(index=False)

    log_action(
        user_id=user["user_id"],
        role=user["role"],
        action="export",
        details=f"Exported {len(logs)} audit log(s) as CSV",
        db_path=db_path,
    )
    return csv_data


# ---------------------------------------------------------------------------
# Real-Time Activity Analytics (Bonus Graphs)
# ---------------------------------------------------------------------------

def get_activity_summary(
    db_path: Path | str = DEFAULT_DB_PATH,
) -> dict[str, pd.DataFrame]:
    """
    Aggregate audit logs into DataFrames for real-time activity charts:
    - actions_per_day: date vs count
    - actions_by_type: action vs count
    - actions_by_role: role vs count
    """
    logs = get_logs(limit=2000, db_path=db_path)
    if not logs:
        return {
            "actions_per_day": pd.DataFrame(columns=["date", "count"]),
            "actions_by_type": pd.DataFrame(columns=["action", "count"]),
            "actions_by_role": pd.DataFrame(columns=["role", "count"]),
        }

    df = pd.DataFrame(logs)
    df["date"] = df["timestamp"].str.slice(0, 10)

    per_day = (
        df.groupby("date")
        .size()
        .reset_index(name="count")
        .sort_values("date")
    )
    by_type = (
        df.groupby("action")
        .size()
        .reset_index(name="count")
        .sort_values("count", ascending=False)
    )
    by_role = (
        df.groupby("role")
        .size()
        .reset_index(name="count")
        .sort_values("count", ascending=False)
    )

    return {
        "actions_per_day": per_day,
        "actions_by_type": by_type,
        "actions_by_role": by_role,
    }


def check_db_health(db_path: Path | str = DEFAULT_DB_PATH) -> bool:
    """Quick database health probe for Availability indicator."""
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = get_connection(db_path)
        conn.execute("SELECT 1").fetchone()
        return True
    except sqlite3.Error:
        return False
    finally:
        if conn is not None:
            conn.close()
