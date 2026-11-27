"""
generate_diagram.py
Generates a clean, high-DPI System Overview Diagram showing the CIA Triad
layers (Confidentiality, Integrity, Availability) and GDPR compliance controls.
"""

from pathlib import Path
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch


def create_cia_diagram(output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)

    fig, ax = plt.subplots(figsize=(11, 6.8), dpi=220)
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 6.8)
    ax.axis("off")

    # Title banner
    ax.text(
        5.5,
        6.45,
        "GDPR-Compliant Mini Hospital Management System — CIA Triad Architecture",
        ha="center",
        va="center",
        fontsize=13,
        fontweight="bold",
        color="#0F172A",
    )

    def draw_box(x, y, w, h, title, body, fc, ec, title_color="#0F172A"):
        box = FancyBboxPatch(
            (x, y),
            w,
            h,
            boxstyle="round,pad=0.08,rounding_size=0.14",
            facecolor=fc,
            edgecolor=ec,
            linewidth=1.8,
        )
        ax.add_patch(box)
        ax.text(
            x + w / 2,
            y + h - 0.24,
            title,
            ha="center",
            va="top",
            fontsize=10,
            fontweight="bold",
            color=title_color,
        )
        ax.text(
            x + w / 2,
            y + h - 0.52,
            body,
            ha="center",
            va="top",
            fontsize=8.3,
            color="#1E293B",
            linespacing=1.35,
        )

    # Layer 1: Users & GDPR Consent Gate (Top)
    draw_box(
        0.5,
        5.15,
        10.0,
        0.95,
        "Presentation & GDPR Governance Layer (Streamlit Dashboard)",
        "GDPR User Consent Banner  |  Login Page (Session State)  |  Role-Specific UIs: Admin, Doctor, Receptionist",
        fc="#EFF6FF",
        ec="#2563EB",
        title_color="#1D4ED8",
    )

    # Layer 2: CIA Triad (3 side-by-side pillars)
    draw_box(
        0.5,
        2.35,
        3.1,
        2.35,
        "CONFIDENTIALITY\n(Privacy & Access)",
        "• PBKDF2-SHA256 Password Hash\n"
        "• RBAC (Admin / Doctor / Recep.)\n"
        "• Data Masking:\n"
        "   ANON_1021, XXX-XXX-4592\n"
        "• Fernet Reversible Encryption\n"
        "• Zero Raw PII for Doctor/Recep.",
        fc="#F5F3FF",
        ec="#7C3AED",
        title_color="#5B21B6",
    )

    draw_box(
        3.95,
        2.35,
        3.1,
        2.35,
        "INTEGRITY\n(Accuracy & Audit)",
        "• Automatic Audit Logging\n"
        "   (login, view, add, update,\n"
        "   anonymize, decrypt, export)\n"
        "• Input Validation & Sanitization\n"
        "• SQLite CHECK & FK Constraints\n"
        "• Admin-Only Audit Log + Filters",
        fc="#ECFDF5",
        ec="#059669",
        title_color="#065F46",
    )

    draw_box(
        7.4,
        2.35,
        3.1,
        2.35,
        "AVAILABILITY\n(Access & Recovery)",
        "• Responsive Streamlit UI\n"
        "• try/except Error Handling\n"
        "• CSV Backup & Export\n"
        "   (Patients & Audit Logs)\n"
        "• Live DB Health Indicator\n"
        "• System Uptime & Last Sync",
        fc="#FFFBEB",
        ec="#D97706",
        title_color="#92400E",
    )

    # Layer 3: GDPR Lifecycle & Analytics + SQLite Database (Bottom)
    draw_box(
        0.5,
        0.35,
        4.75,
        1.55,
        "GDPR Lifecycle & Real-Time Analytics",
        "• Data Retention Timer (Active / Expiring / Expired)\n"
        "• Admin Right-to-Erasure Purge (gdpr_purge)\n"
        "• Live Activity Graphs (Actions/Day & By Type)",
        fc="#FDF2F8",
        ec="#DB2777",
        title_color="#9D174D",
    )

    draw_box(
        5.75,
        0.35,
        4.75,
        1.55,
        "Secure Persistent Storage (SQLite + Fernet Key)",
        "• users (user_id, username, salted_hash, role)\n"
        "• patients (raw, masked, Fernet-encrypted, retention)\n"
        "• logs (log_id, user_id, role, action, timestamp, details)",
        fc="#F1F5F9",
        ec="#475569",
        title_color="#0F172A",
    )

    # Arrows connecting layers
    arrow_props = dict(arrowstyle="<->", color="#475569", lw=1.6)
    for cx in [2.05, 5.5, 8.95]:
        ax.annotate("", xy=(cx, 4.72), xytext=(cx, 5.13), arrowprops=arrow_props)

    ax.annotate("", xy=(2.85, 1.92), xytext=(2.85, 2.33), arrowprops=arrow_props)
    ax.annotate("", xy=(5.5, 1.92), xytext=(5.5, 2.33), arrowprops=arrow_props)
    ax.annotate("", xy=(8.15, 1.92), xytext=(8.15, 2.33), arrowprops=arrow_props)
    ax.annotate("", xy=(5.73, 1.12), xytext=(5.27, 1.12), arrowprops=arrow_props)

    fig.tight_layout()
    fig.savefig(output_path, dpi=220, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print(f"Diagram saved to: {output_path}")


if __name__ == "__main__":
    out = Path(__file__).resolve().parent.parent / "report_assets" / "cia_architecture.png"
    create_cia_diagram(out)
