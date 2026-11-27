"""
app.py
GDPR-Compliant Mini Hospital Management System implementing the CIA Triad.
Full Feature Set (Day 1 + Day 2 + Day 3):
- Confidentiality: Password hashing, RBAC (Admin/Doctor/Receptionist), Data Masking, Fernet Encryption
- Integrity: Automatic Activity Audit Logs, Search/Filter, Input Validation, DB Constraints
- Availability: try/except Error Handling, CSV Backup/Export, DB Health & Live Uptime Footer
- GDPR & Bonus: User Consent Banner, Data Retention Timer & Purge, Real-Time Activity Graphs
"""

from datetime import datetime, timezone
import time

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

from auth import authenticate_user, logout_user
from database import setup_database
from gdpr_utils import (
    check_db_health,
    enrich_with_retention,
    export_logs_csv,
    export_patients_csv,
    get_activity_summary,
    purge_expired_patients,
)
from logger import get_logs, log_action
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


st.set_page_config(
    page_title="GDPR Hospital Management System",
    page_icon="🏥",
    layout="wide",
)


def init_session_state() -> None:
    """Initialize required Streamlit session state keys."""
    if "app_start_time" not in st.session_state:
        st.session_state.app_start_time = time.time()
    if "user" not in st.session_state:
        st.session_state.user = None
    if "gdpr_consent" not in st.session_state:
        st.session_state.gdpr_consent = False
    if "last_sync" not in st.session_state:
        st.session_state.last_sync = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def refresh_sync_time() -> None:
    st.session_state.last_sync = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def format_uptime(start_time: float) -> str:
    """Format elapsed uptime as HH:MM:SS."""
    elapsed = int(time.time() - start_time)
    hours, rem = divmod(elapsed, 3600)
    minutes, seconds = divmod(rem, 60)
    return f"{hours:02d}:{minutes:02d}:{seconds:02d}"


def render_footer() -> None:
    """Display DB health, system uptime, and last synchronization timestamp."""
    st.divider()
    db_ok = check_db_health()
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.caption("🏥 GDPR-Compliant Hospital HMS")
    with col2:
        status_text = "🟢 Database Online" if db_ok else "🔴 Database Offline"
        st.caption(status_text)
    with col3:
        st.caption(f"⏱️ System Uptime: `{format_uptime(st.session_state.app_start_time)}`")
    with col4:
        st.caption(f"🔄 Last Sync: `{st.session_state.last_sync}`")


def render_gdpr_consent_banner() -> None:
    """Bonus GDPR User Consent Banner shown before login/dashboard access."""
    st.warning(
        "**GDPR Privacy & Data Processing Notice:** This Hospital Management System "
        "processes personal health data in compliance with GDPR principles (Lawfulness, "
        "Data Minimization, Storage Limitation, and Accountability). All user actions are "
        "recorded in an Integrity Audit Log. By proceeding, you acknowledge and consent "
        "to these security and privacy controls."
    )
    col_accept, col_info = st.columns([1, 3])
    with col_accept:
        if st.button("✅ I Acknowledge & Consent", type="primary", width="stretch"):
            st.session_state.gdpr_consent = True
            try:
                log_action(
                    user_id=None,
                    role="guest",
                    action="gdpr_consent",
                    details="User accepted GDPR privacy and audit logging notice",
                )
            except RuntimeError:
                pass
            refresh_sync_time()
            st.rerun()
    with col_info:
        st.caption("Consent is required before authenticating into the hospital dashboard.")


def render_login_page() -> None:
    """Render user authentication page with GDPR consent gate."""
    st.title("🏥 Hospital Management System — Login")
    st.markdown(
        "Privacy-centric dashboard implementing the **CIA Triad** "
        "(Confidentiality, Integrity, Availability) & **GDPR** principles."
    )

    if not st.session_state.gdpr_consent:
        render_gdpr_consent_banner()
        return

    col_left, col_center, col_right = st.columns([1, 1.5, 1])
    with col_center:
        with st.form("login_form", clear_on_submit=False):
            st.subheader("Sign In")
            username = st.text_input("Username", placeholder="e.g., admin, Dr. Bob, Alice_recep")
            password = st.text_input("Password", type="password", placeholder="Enter password")
            submitted = st.form_submit_button("Login", width="stretch")

            if submitted:
                if not username.strip() or not password:
                    st.warning("Please enter both username and password.")
                else:
                    try:
                        user = authenticate_user(username, password)
                        if user:
                            st.session_state.user = user
                            refresh_sync_time()
                            st.success(f"Welcome, {user['username']} ({user['role'].title()})!")
                            st.rerun()
                        else:
                            st.error("Invalid username or password. This attempt has been logged.")
                    except RuntimeError as err:
                        st.error(f"System error during login: {err}")

        with st.expander("Default Test Credentials"):
            st.markdown(
                """
                | Role | Username | Password |
                |---|---|---|
                | **Admin** | `admin` | `admin123` |
                | **Doctor** | `Dr. Bob` | `doc123` |
                | **Receptionist** | `Alice_recep` | `rec123` |
                """
            )


def render_activity_graphs() -> None:
    """Render real-time activity graphs (actions per day, by type, by role)."""
    st.subheader("📊 Real-Time Activity Analytics")
    try:
        summary = get_activity_summary()
        per_day = summary["actions_per_day"]
        by_type = summary["actions_by_type"]
        by_role = summary["actions_by_role"]

        if per_day.empty:
            st.info("No activity data recorded yet.")
            return

        col1, col2 = st.columns(2)

        with col1:
            st.markdown("**User Actions per Day**")
            fig1, ax1 = plt.subplots(figsize=(6, 3.5))
            ax1.bar(per_day["date"], per_day["count"], color="#2563EB")
            ax1.set_xlabel("Date (UTC)")
            ax1.set_ylabel("Actions")
            ax1.tick_params(axis="x", rotation=30)
            fig1.tight_layout()
            st.pyplot(fig1)
            plt.close(fig1)

        with col2:
            st.markdown("**Actions Breakdown by Type**")
            fig2, ax2 = plt.subplots(figsize=(6, 3.5))
            ax2.barh(by_type["action"], by_type["count"], color="#10B981")
            ax2.set_xlabel("Count")
            ax2.invert_yaxis()
            fig2.tight_layout()
            st.pyplot(fig2)
            plt.close(fig2)

        st.markdown("**Actions by Role**")
        st.dataframe(by_role, width="stretch")
    except RuntimeError as err:
        st.error(f"Could not generate analytics: {err}")


def render_admin_dashboard(user: dict) -> None:
    """Admin view: Full raw & anonymized data, Fernet, Retention, Export, Audit Logs & Analytics."""
    st.title("🛡️ Admin Dashboard — Full Privacy & Governance Control")

    # Top KPI Metrics
    try:
        raw_records = get_patients_raw(user, log_view=False)
        enriched_records = enrich_with_retention(raw_records)
        all_logs = get_logs(limit=2000)

        total_patients = len(enriched_records)
        anon_count = sum(1 for r in enriched_records if r["is_anonymized"] == 1)
        expired_count = sum(1 for r in enriched_records if r["retention_status"] == "Expired")
        anon_pct = int((anon_count / total_patients) * 100) if total_patients else 0

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Total Patients", total_patients)
        m2.metric("Anonymized & Encrypted", f"{anon_count}/{total_patients} ({anon_pct}%)")
        m3.metric("Expired (GDPR Retention)", expired_count)
        m4.metric("Audit Log Entries", len(all_logs))
    except (PermissionError, RuntimeError) as err:
        st.error(f"Error loading KPI metrics: {err}")
        enriched_records = []

    tab_records, tab_anon, tab_manage, tab_logs, tab_analytics = st.tabs(
        [
            "📋 Raw & Anonymized Data",
            "🔐 Anonymize & Fernet Decrypt",
            "➕ Add / Edit Patient",
            "📜 Integrity Audit Log",
            "📊 Analytics & Backups",
        ]
    )

    with tab_records:
        st.subheader("Patient Records (Raw + Anonymized + GDPR Retention Timer)")
        if enriched_records:
            df_raw = pd.DataFrame(enriched_records)
            display_cols = [
                "patient_id",
                "name",
                "contact",
                "diagnosis",
                "anonymized_name",
                "anonymized_contact",
                "is_anonymized",
                "date_added",
                "expiry_date",
                "days_remaining",
                "retention_status",
            ]
            st.dataframe(df_raw[display_cols], width="stretch")

            if st.button("🗑️ Purge Expired GDPR Records", width="content"):
                try:
                    purged = purge_expired_patients(user)
                    refresh_sync_time()
                    if purged > 0:
                        st.success(f"Purged {purged} expired patient record(s) per GDPR Storage Limitation.")
                        st.rerun()
                    else:
                        st.info("No expired records found. All patient records are within retention period.")
                except (PermissionError, RuntimeError) as err:
                    st.error(str(err))
        else:
            st.info("No patient records found.")

    with tab_anon:
        st.subheader("Data Masking & Fernet Reversible Encryption")
        st.markdown(
            "Triggering anonymization masks patient names (`ANON_XXXX`) and contacts (`XXX-XXX-4592`), "
            "and encrypts sensitive fields using **Fernet symmetric encryption**."
        )

        col_a, col_b = st.columns(2)
        with col_a:
            if st.button("🔒 Anonymize & Encrypt All Records", type="primary", width="stretch"):
                try:
                    count = anonymize_patients(user)
                    refresh_sync_time()
                    st.success(f"Successfully anonymized & Fernet-encrypted {count} patient record(s).")
                    st.rerun()
                except (PermissionError, RuntimeError) as err:
                    st.error(str(err))

        with col_b:
            st.markdown("**Reversible Decryption (Fernet)**")
            try:
                encrypted_ids = [r["patient_id"] for r in enriched_records if r["is_anonymized"] == 1]
                if encrypted_ids:
                    selected_pid = st.selectbox("Select Encrypted Patient ID", encrypted_ids)
                    if st.button("🔓 Decrypt Selected Record", width="stretch"):
                        decrypted = decrypt_patient_record(user, int(selected_pid))
                        st.success(f"Decrypted Patient ID {selected_pid}:")
                        st.json(decrypted)
                else:
                    st.info("No Fernet-encrypted records yet. Click 'Anonymize & Encrypt All Records' first.")
            except (PermissionError, ValueError, RuntimeError) as err:
                st.error(str(err))

    with tab_manage:
        _render_add_edit_forms(user)

    with tab_logs:
        st.subheader("Integrity Audit Log (Admin Only)")
        f1, f2, f3 = st.columns(3)
        with f1:
            role_filter = st.selectbox("Filter by Role", ["All", "admin", "doctor", "receptionist", "guest", "unknown"])
        with f2:
            action_filter = st.selectbox(
                "Filter by Action",
                [
                    "All",
                    "login",
                    "failed_login",
                    "logout",
                    "view",
                    "add",
                    "update",
                    "anonymization",
                    "decrypt",
                    "export",
                    "gdpr_consent",
                    "gdpr_purge",
                    "unauthorized_access",
                ],
            )
        with f3:
            keyword = st.text_input("Search Details", placeholder="Keyword...")

        try:
            logs = get_logs(limit=500, role_filter=role_filter, action_filter=action_filter)
            if keyword.strip():
                kw = keyword.strip().lower()
                logs = [l for l in logs if kw in (l.get("details") or "").lower()]

            if logs:
                st.dataframe(pd.DataFrame(logs), width="stretch")
            else:
                st.info("No audit logs match the selected filters.")
        except RuntimeError as err:
            st.error(f"Could not load logs: {err}")

    with tab_analytics:
        render_activity_graphs()
        st.divider()
        st.subheader("💾 Availability: Data Backup & CSV Export")
        c1, c2, c3 = st.columns(3)
        try:
            with c1:
                anon_csv = export_patients_csv(user, mode="anonymized")
                st.download_button(
                    "⬇️ Download Anonymized Patients (CSV)",
                    data=anon_csv,
                    file_name="patients_anonymized_backup.csv",
                    mime="text/csv",
                    width="stretch",
                )
            with c2:
                raw_csv = export_patients_csv(user, mode="raw")
                st.download_button(
                    "⬇️ Download Raw Patients Backup (CSV)",
                    data=raw_csv,
                    file_name="patients_raw_backup.csv",
                    mime="text/csv",
                    width="stretch",
                )
            with c3:
                logs_csv = export_logs_csv(user)
                st.download_button(
                    "⬇️ Download Integrity Audit Logs (CSV)",
                    data=logs_csv,
                    file_name="integrity_audit_logs.csv",
                    mime="text/csv",
                    width="stretch",
                )
        except (PermissionError, RuntimeError) as err:
            st.error(f"Export error: {err}")


def render_doctor_dashboard(user: dict) -> None:
    """Doctor view: Access to anonymized patient data ONLY + CSV export of anonymized view."""
    st.title("🩺 Doctor Dashboard — Anonymized Patient Records")
    st.info(
        "Privacy Policy (GDPR Data Minimization): Patient identities are masked "
        "(`ANON_XXXX`, `XXX-XXX-4592`). Raw personal identifiers are restricted."
    )

    try:
        anon_records = get_patients_anonymized(user, log_view=False)
        enriched = enrich_with_retention(anon_records)

        c1, c2 = st.columns([1, 1])
        with c1:
            if st.button("🔄 Refresh Anonymized Records"):
                anon_records = get_patients_anonymized(user, log_view=True)
                enriched = enrich_with_retention(anon_records)
                refresh_sync_time()
        with c2:
            show_masked_diag = st.toggle("Mask Diagnosis Codes (Extra Privacy Mode)", value=False)

        if enriched:
            df = pd.DataFrame(enriched)
            cols = [
                "patient_id",
                "anonymized_name",
                "anonymized_contact",
                "masked_diagnosis" if show_masked_diag else "diagnosis",
                "anonymization_status",
                "date_added",
                "days_remaining",
                "retention_status",
            ]
            st.dataframe(df[cols], width="stretch")

            anon_csv = export_patients_csv(user, mode="anonymized")
            st.download_button(
                "⬇️ Export Anonymized Records (CSV)",
                data=anon_csv,
                file_name="doctor_anonymized_patients.csv",
                mime="text/csv",
            )
        else:
            st.info("No patient records available.")
    except (PermissionError, RuntimeError) as err:
        st.error(str(err))


def render_receptionist_dashboard(user: dict) -> None:
    """Receptionist view: Add/Edit records ONLY — cannot view sensitive or masked patient data."""
    st.title("🗂️ Receptionist Dashboard — Record Intake & Updates")
    st.warning(
        "Confidentiality Restriction: Receptionists can add or update patient records, "
        "but cannot view sensitive medical data or masked patient identifiers."
    )
    _render_add_edit_forms(user)

    st.subheader("Record Intake Directory (Non-Sensitive Metadata Only)")
    try:
        directory = get_patient_directory_for_receptionist(user)
        if directory:
            st.dataframe(pd.DataFrame(directory), width="stretch")
        else:
            st.info("No records in directory yet.")
    except (PermissionError, RuntimeError) as err:
        st.error(str(err))


def _render_add_edit_forms(user: dict) -> None:
    """Shared Add/Edit patient forms for Admin & Receptionist."""
    col1, col2 = st.columns(2)

    with col1:
        with st.form("add_patient_form", clear_on_submit=True):
            st.subheader("➕ Add New Patient")
            new_name = st.text_input("Full Name", placeholder="e.g., Zainab Fatima")
            new_contact = st.text_input("Contact Number", placeholder="e.g., 0300-123-4567")
            new_diagnosis = st.text_input("Diagnosis", placeholder="e.g., Viral Fever")
            new_retention = st.number_input("GDPR Retention Period (Days)", min_value=1, max_value=3650, value=90)
            submit_add = st.form_submit_button("Add Patient", width="stretch")

            if submit_add:
                try:
                    pid = add_patient(user, new_name, new_contact, new_diagnosis, int(new_retention))
                    refresh_sync_time()
                    st.success(f"Patient record added successfully (ID: {pid}).")
                except (ValueError, PermissionError, RuntimeError) as err:
                    st.error(str(err))

    with col2:
        with st.form("edit_patient_form", clear_on_submit=True):
            st.subheader("✏️ Update Existing Patient")
            directory = get_patient_directory_for_receptionist(user)
            existing_ids = [item["patient_id"] for item in directory]
            if existing_ids:
                edit_pid = st.selectbox("Select Patient ID to Update", existing_ids)
                edit_name = st.text_input("Updated Full Name", placeholder="Enter updated name")
                edit_contact = st.text_input("Updated Contact Number", placeholder="e.g., 0300-987-6543")
                edit_diagnosis = st.text_input("Updated Diagnosis", placeholder="Enter updated diagnosis")
                edit_retention = st.number_input(
                    "Updated Retention Period (Days)", min_value=1, max_value=3650, value=90
                )
                submit_edit = st.form_submit_button("Update Record", width="stretch")

                if submit_edit:
                    try:
                        updated = update_patient(
                            user,
                            int(edit_pid),
                            edit_name,
                            edit_contact,
                            edit_diagnosis,
                            int(edit_retention),
                        )
                        if updated:
                            refresh_sync_time()
                            st.success(f"Patient ID {edit_pid} updated and logged.")
                        else:
                            st.error(f"Patient ID {edit_pid} not found.")
                    except (ValueError, PermissionError, RuntimeError) as err:
                        st.error(str(err))
            else:
                st.info("Add a patient first to enable updates.")
                st.form_submit_button("Update Record", disabled=True, width="stretch")


def render_dashboard() -> None:
    """Dispatch to the appropriate role-based view."""
    user = st.session_state.user

    with st.sidebar:
        st.header("👤 User Session")
        st.markdown(f"**Username:** `{user['username']}`")
        st.markdown(f"**Role:** `{user['role'].upper()}`")
        st.markdown("**GDPR Consent:** `Accepted ✅`")
        st.divider()
        st.caption("🔐 RBAC & Audit Logging Active")
        if st.button("Logout", width="stretch"):
            try:
                logout_user(user)
            except RuntimeError:
                pass
            st.session_state.user = None
            st.rerun()

    role = user["role"]
    if role == "admin":
        render_admin_dashboard(user)
    elif role == "doctor":
        render_doctor_dashboard(user)
    elif role == "receptionist":
        render_receptionist_dashboard(user)
    else:
        st.error("Unknown role. Access denied.")


def main() -> None:
    init_session_state()

    try:
        setup_database()
        seed_sample_patients()
    except RuntimeError as err:
        st.error(f"Critical database startup error: {err}")
        st.stop()

    if st.session_state.user is None:
        render_login_page()
    else:
        render_dashboard()

    render_footer()


if __name__ == "__main__":
    main()
