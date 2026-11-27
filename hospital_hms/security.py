"""
security.py
Confidentiality utilities:
- Password hashing & verification (hashlib PBKDF2-HMAC-SHA256)
- Data masking for sensitive identifiers (name, contact, diagnosis)
- Reversible Fernet symmetric encryption (cryptography.fernet)
"""

import hashlib
import hmac
import os
from pathlib import Path
import re
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken


PBKDF2_ITERATIONS = 100_000
DEFAULT_KEY_PATH = Path(__file__).resolve().parent / ".fernet.key"


# ---------------------------------------------------------------------------
# Password Hashing (hashlib)
# ---------------------------------------------------------------------------

def hash_password(password: str, salt: Optional[str] = None) -> str:
    """Hash a plaintext password with a random or provided hex salt."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")

    if salt is None:
        salt = os.urandom(16).hex()

    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        PBKDF2_ITERATIONS,
    )
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored 'salt$hash' string."""
    if not password or not stored_hash or "$" not in stored_hash:
        return False

    try:
        salt, expected_hex = stored_hash.split("$", 1)
        computed = hash_password(password, salt=salt)
        _, computed_hex = computed.split("$", 1)
        return hmac.compare_digest(computed_hex, expected_hex)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Data Masking
# ---------------------------------------------------------------------------

def mask_name(name: str, patient_id: Optional[int] = None) -> str:
    """
    Mask a patient's name into an anonymized identifier such as 'ANON_1021'.
    Uses patient_id when provided, otherwise derives a 4-digit SHA-256 suffix.
    """
    if not name or not name.strip():
        return "ANON_0000"

    if patient_id is not None:
        return f"ANON_{1000 + int(patient_id)}"

    digest = hashlib.sha256(name.strip().lower().encode("utf-8")).hexdigest()
    numeric_code = int(digest[:6], 16) % 9000 + 1000
    return f"ANON_{numeric_code}"


def mask_contact(contact: str) -> str:
    """
    Mask a contact number while retaining only the last 4 digits.
    Example: '555-234-4592' -> 'XXX-XXX-4592'
    """
    digits = re.sub(r"\D", "", contact or "")
    if len(digits) < 4:
        return "XXX-XXX-XXXX"
    return f"XXX-XXX-{digits[-4:]}"


def mask_diagnosis(diagnosis: str) -> str:
    """
    Mask sensitive diagnosis text into a non-identifying SHA-256 token.
    Example: 'Hypertension' -> 'DIAG_A3F91C'
    """
    if not diagnosis or not diagnosis.strip():
        return "DIAG_UNKNOWN"
    digest = hashlib.sha256(diagnosis.strip().lower().encode("utf-8")).hexdigest()[:6].upper()
    return f"DIAG_{digest}"


# ---------------------------------------------------------------------------
# Fernet Reversible Encryption (Bonus)
# ---------------------------------------------------------------------------

def load_or_create_fernet_key(key_path: Path | str = DEFAULT_KEY_PATH) -> bytes:
    """Load an existing Fernet key from disk or generate and persist a new one."""
    path = Path(key_path)
    if path.exists():
        key = path.read_bytes().strip()
        # Validate key format
        Fernet(key)
        return key

    key = Fernet.generate_key()
    path.write_bytes(key)
    return key


def encrypt_value(plaintext: str, key: Optional[bytes] = None, key_path: Path | str = DEFAULT_KEY_PATH) -> str:
    """Encrypt a plaintext string using Fernet symmetric encryption."""
    if plaintext is None:
        raise ValueError("Plaintext cannot be None.")
    fernet_key = key if key is not None else load_or_create_fernet_key(key_path)
    token = Fernet(fernet_key).encrypt(str(plaintext).encode("utf-8"))
    return token.decode("utf-8")


def decrypt_value(token: str, key: Optional[bytes] = None, key_path: Path | str = DEFAULT_KEY_PATH) -> str:
    """Decrypt a Fernet token back to plaintext."""
    if not token:
        raise ValueError("Encrypted token cannot be empty.")
    fernet_key = key if key is not None else load_or_create_fernet_key(key_path)
    try:
        plaintext = Fernet(fernet_key).decrypt(token.encode("utf-8"))
        return plaintext.decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("Decryption failed: invalid key or tampered ciphertext.") from exc
