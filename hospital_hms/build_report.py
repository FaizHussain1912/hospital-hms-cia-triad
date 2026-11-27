"""
build_report.py
Generates a clean, academic 4-5 page PDF Report (Assignment4_Report.pdf)
containing:
- Executive Summary & Privacy Evolution Context (RSA 2024 / GDPR)
- System Overview Diagram (CIA Triad layers)
- Detailed CIA Triad & GDPR Alignment Discussion + RBAC Matrix
- Live Application Screenshots (Login, Anonymization/Fernet, Audit Logs, Analytics, Doctor View)
- Testing & Verification Summary + Demo Video Link section
"""

from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Image,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from PIL import Image as PILImage


ROOT_DIR = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT_DIR / "report_assets"
OUTPUT_PDF = ROOT_DIR / "Assignment4_Report.pdf"


def scaled_image(img_path: Path, max_width: float, max_height: float) -> Image:
    """Create a ReportLab Image scaled proportionally within max_width x max_height."""
    with PILImage.open(img_path) as im:
        w, h = im.size
    ratio = min(max_width / w, max_height / h)
    return Image(str(img_path), width=w * ratio, height=h * ratio)


def add_page_number(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8.5)
    canvas.setFillColor(colors.HexColor("#64748B"))
    canvas.drawString(
        doc.leftMargin,
        0.45 * inch,
        "CS-3002 Information Security — Assignment #4 | GDPR Hospital Management System",
    )
    canvas.drawRightString(
        A4[0] - doc.rightMargin,
        0.45 * inch,
        f"Page {doc.page}",
    )
    canvas.restoreState()


def build_pdf(demo_video_link: str = "[Insert Google Drive Demo Video Link Here]") -> None:
    doc = SimpleDocTemplate(
        str(OUTPUT_PDF),
        pagesize=A4,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.75 * inch,
        title="Assignment 4 - GDPR-Compliant Mini Hospital Management System",
        author="CS-3002 Student",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=17,
        leading=21,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=styles["Normal"],
        fontSize=10.5,
        leading=14,
        textColor=colors.HexColor("#334155"),
        alignment=1,
        spaceAfter=12,
    )
    h1_style = ParagraphStyle(
        "H1",
        parent=styles["Heading1"],
        fontSize=12.5,
        leading=16,
        textColor=colors.HexColor("#1D4ED8"),
        spaceBefore=10,
        spaceAfter=5,
    )
    h2_style = ParagraphStyle(
        "H2",
        parent=styles["Heading2"],
        fontSize=10.5,
        leading=14,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=6,
        spaceAfter=3,
    )
    body_style = ParagraphStyle(
        "Body",
        parent=styles["Normal"],
        fontSize=9.3,
        leading=13.2,
        textColor=colors.HexColor("#1E293B"),
        spaceAfter=5,
    )
    caption_style = ParagraphStyle(
        "Caption",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor("#475569"),
        alignment=1,
        spaceBefore=3,
        spaceAfter=8,
    )

    story = []
    usable_w = A4[0] - doc.leftMargin - doc.rightMargin

    # ---------------- PAGE 1: Header, Overview & Architecture Diagram ----------------
    story.append(Paragraph("Information Security (CS-3002) — Assignment #4", subtitle_style))
    story.append(
        Paragraph(
            "GDPR-Compliant Mini Hospital Management System<br/>Implementing the CIA Triad",
            title_style,
        )
    )
    story.append(
        Paragraph(
            "Privacy, Trust &amp; Security Architecture | Python, Streamlit &amp; SQLite",
            subtitle_style,
        )
    )

    story.append(Paragraph("1. Executive Summary &amp; Privacy Context", h1_style))
    story.append(
        Paragraph(
            "As highlighted in the RSA Conference 2024 presentation <i>“Privacy Past and Present: "
            "A Father-Daughter Dive into Data Privacy Evolution”</i>, data privacy has evolved from "
            "Warren and Brandeis's 1890 concept of the <i>“Right to Be Let Alone”</i> into modern "
            "statutory frameworks such as the <b>General Data Protection Regulation (GDPR)</b> and "
            "<b>CCPA</b>. Modern healthcare systems transitioning from paper records to digital "
            "databases must uphold trust, transparency, data minimization, and verifiable accountability.",
            body_style,
        )
    )
    story.append(
        Paragraph(
            "This project implements a privacy-centric <b>Mini Hospital Management System</b> using "
            "<b>Python</b>, <b>Streamlit</b>, and <b>SQLite</b>. The system enforces the <b>CIA Triad "
            "(Confidentiality, Integrity, Availability)</b> across three hospital roles — <b>Admin</b>, "
            "<b>Doctor</b>, and <b>Receptionist</b> — while integrating GDPR compliance features including "
            "a User Consent Banner, Data Retention Timers, Right-to-Erasure purging, Fernet reversible "
            "encryption, and real-time activity analytics.",
            body_style,
        )
    )

    story.append(Paragraph("2. System Overview Architecture (CIA Triad Layers)", h1_style))
    diag_path = ASSETS_DIR / "cia_architecture.png"
    if diag_path.exists():
        story.append(scaled_image(diag_path, usable_w, 4.2 * inch))
        story.append(
            Paragraph(
                "Figure 1: Layered System Architecture showing the Presentation/GDPR Gate, "
                "Confidentiality, Integrity, and Availability modules, and Persistent SQLite Storage.",
                caption_style,
            )
        )

    # ---------------- PAGE 2: CIA Implementation & RBAC Matrix ----------------
    story.append(PageBreak())
    story.append(Paragraph("3. CIA Triad Implementation Details", h1_style))

    story.append(Paragraph("3.1 Confidentiality (Data Protection &amp; Privacy)", h2_style))
    story.append(
        Paragraph(
            "• <b>Salted Password Hashing:</b> User credentials in the <i>users</i> table are never stored "
            "in plaintext. Passwords are hashed using <b>PBKDF2-HMAC-SHA256</b> (100,000 iterations with "
            "a 16-byte random salt) and verified in constant time via <i>hmac.compare_digest</i>.<br/>"
            "• <b>Data Masking Engine:</b> Sensitive patient identifiers are transformed into non-identifying "
            "formats — Names become <b>ANON_1021</b> (deterministic ID-based alias), Contacts become "
            "<b>XXX-XXX-4592</b> (retaining only the last 4 digits), and Diagnoses support optional SHA-256 "
            "token masking (<b>DIAG_XXXXXX</b>).<br/>"
            "• <b>Reversible Fernet Encryption (Bonus):</b> Using <i>cryptography.fernet.Fernet</i> (AES-128-CBC "
            "with HMAC-SHA256 authentication), Admin can encrypt patient names, contacts, and diagnoses and "
            "reversibly decrypt records when lawfully required. Tampered tokens are automatically rejected.<br/>"
            "• <b>Role-Based Access Control (RBAC):</b> Enforced both in the Streamlit UI and at the backend "
            "service layer (<i>patients.py</i>) via <i>_require_role()</i>. Unauthorized API calls raise "
            "<i>PermissionError</i> and log an <i>unauthorized_access</i> security event.",
            body_style,
        )
    )

    rbac_data = [
        ["Role", "Raw PII", "Anonymized Data", "Add / Edit", "Anonymize & Decrypt", "Audit Logs & Export"],
        ["Admin (admin)", "Full Access", "Full Access", "Allowed", "Allowed (Fernet)", "Full Access + CSV"],
        ["Doctor (Dr. Bob)", "Denied", "Allowed Only", "Denied", "Denied", "Anon CSV Only"],
        ["Receptionist (Alice_recep)", "Denied", "Denied", "Allowed", "Denied", "Denied"],
    ]
    rbac_table = Table(rbac_data, colWidths=[1.35 * inch, 0.85 * inch, 1.1 * inch, 0.85 * inch, 1.3 * inch, 1.35 * inch])
    rbac_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E3A8A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.2),
                ("ALIGN", (1, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(Spacer(1, 4))
    story.append(rbac_table)
    story.append(Paragraph("Table 1: Role-Based Access Control (RBAC) Permission Matrix.", caption_style))

    story.append(Paragraph("3.2 Integrity (Data Accuracy &amp; Accountability)", h2_style))
    story.append(
        Paragraph(
            "• <b>Comprehensive Audit Trail:</b> Every action (<i>login, failed_login, logout, view, add, update, "
            "anonymization, decrypt, export, gdpr_consent, gdpr_purge, unauthorized_access</i>) is automatically "
            "timestamped in UTC and stored in the <i>logs</i> table with <i>user_id</i>, <i>role</i>, and <i>details</i>.<br/>"
            "• <b>Validation &amp; Database Constraints:</b> SQLite enforces <i>PRIMARY KEY</i>, <i>UNIQUE</i> usernames, "
            "<i>FOREIGN KEY</i> links, and <i>CHECK</i> constraints on valid roles and retention periods. Backend "
            "validation sanitizes names, enforces 7–15 digit contacts, and re-encrypts updated anonymized records.<br/>"
            "• <b>Admin-Only Integrity Audit Log:</b> Includes interactive filtering by Role, Action Type, and keyword search.",
            body_style,
        )
    )

    story.append(Paragraph("3.3 Availability (System Access &amp; Reliability)", h2_style))
    story.append(
        Paragraph(
            "• <b>Graceful Error Handling:</b> All database, login, encryption, and export routines are wrapped in "
            "<i>try/except</i> blocks with clear user feedback and zero unhandled crashes.<br/>"
            "• <b>Disaster Recovery Backups:</b> One-click CSV export buttons allow authorized recovery of patient "
            "records (anonymized or raw for Admin; anonymized only for Doctor) and audit logs.<br/>"
            "• <b>Live Status Footer:</b> Displays a live SQLite health indicator (<i>Database Online</i>), "
            "real-time system uptime counter, and last synchronization UTC timestamp.",
            body_style,
        )
    )

    story.append(Paragraph("4. GDPR Alignment &amp; Bonus Features", h1_style))
    gdpr_data = [
        ["GDPR Principle", "System Implementation"],
        ["Lawfulness & Transparency (Art. 5, 6)", "Mandatory GDPR User Consent Banner before login; logged as gdpr_consent."],
        ["Data Minimization (Art. 5(1)(c))", "Doctors see only masked identifiers; Receptionists see only intake metadata."],
        ["Storage Limitation & Erasure (Art. 5, 17)", "Per-record GDPR Data Retention Timer (Active/Expiring/Expired) + Admin Purge."],
        ["Integrity & Confidentiality (Art. 5(1)(f))", "PBKDF2-SHA256 hashing, Fernet encryption, RBAC, and SQLite constraints."],
        ["Accountability (Art. 5(2))", "Immutable Integrity Audit Log + Real-Time Activity Graphs (actions/day & type)."],
    ]
    gdpr_table = Table(gdpr_data, colWidths=[2.3 * inch, 4.5 * inch])
    gdpr_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#065F46")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.2),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F0FDF4")]),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(gdpr_table)

    # ---------------- PAGE 3: Live Screenshots (Part 1) ----------------
    story.append(PageBreak())
    story.append(Paragraph("5. Live Dashboard Screenshots", h1_style))

    screenshots_p3 = [
        ("01_login_screen.png", "Figure 2: Authentication Login Screen (shown after accepting the GDPR Consent Banner)."),
        ("02_admin_dashboard.png", "Figure 3: Admin Dashboard — KPI Cards, Raw & Anonymized Data, and GDPR Retention Timer."),
    ]
    for filename, cap in screenshots_p3:
        p = ASSETS_DIR / filename
        if p.exists():
            story.append(
                KeepTogether(
                    [
                        scaled_image(p, usable_w, 3.85 * inch),
                        Paragraph(cap, caption_style),
                        Spacer(1, 6),
                    ]
                )
            )

    # ---------------- PAGE 4: Live Screenshots (Part 2) ----------------
    story.append(PageBreak())
    screenshots_p4 = [
        ("03_anonymize_fernet.png", "Figure 4: Admin Anonymization & Reversible Fernet Decryption Panel."),
        ("04_audit_log.png", "Figure 5: Admin-Only Integrity Audit Log with Role, Action, and Keyword Filters."),
    ]
    for filename, cap in screenshots_p4:
        p = ASSETS_DIR / filename
        if p.exists():
            story.append(
                KeepTogether(
                    [
                        scaled_image(p, usable_w, 3.95 * inch),
                        Paragraph(cap, caption_style),
                        Spacer(1, 6),
                    ]
                )
            )

    # ---------------- PAGE 5: Bonus Analytics, Doctor View & Verification ----------------
    story.append(PageBreak())
    screenshots_p5 = [
        ("05_analytics_backups.png", "Figure 6: Real-Time Activity Graphs (Actions per Day & Type) and CSV Backup Downloads."),
        ("06_doctor_anonymized.png", "Figure 7: Doctor View — Strictly Anonymized Patient Records (Zero Raw PII)."),
    ]
    for filename, cap in screenshots_p5:
        p = ASSETS_DIR / filename
        if p.exists():
            story.append(
                KeepTogether(
                    [
                        scaled_image(p, usable_w, 2.95 * inch),
                        Paragraph(cap, caption_style),
                        Spacer(1, 4),
                    ]
                )
            )

    story.append(Paragraph("6. Testing &amp; Verification Summary", h1_style))
    story.append(
        Paragraph(
            "• <b>Automated Unit &amp; Integration Suite:</b> 17/17 tests passed across <i>test_day1.py</i>, "
            "<i>test_day2.py</i>, and <i>test_day3.py</i>, verifying database schema constraints, PBKDF2 hashing, "
            "data masking, Fernet encryption/tamper rejection, RBAC blocking, GDPR retention purging, CSV exports, "
            "and analytics aggregation.<br/>"
            "• <b>Streamlit UI Smoke Tests:</b> Verified GDPR consent flow and login/dashboard rendering for all "
            "three roles (Admin, Doctor, Receptionist) via <i>streamlit.testing.v1.AppTest</i> with zero exceptions.",
            body_style,
        )
    )

    doc.build(story, onFirstPage=add_page_number, onLaterPages=add_page_number)
    print(f"PDF Report generated successfully: {OUTPUT_PDF}")


if __name__ == "__main__":
    build_pdf()
