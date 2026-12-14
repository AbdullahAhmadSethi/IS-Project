"""
Cryptographic utilities for SafeVoice.

- AES-256-GCM authenticated encryption for complaint descriptions, committee/reporter
  messages, and TOTP secrets.
- CSPRNG tracking code generation via Python's `secrets` module.
- SHA-256 hashing of tracking codes (plaintext tracking codes are never stored).
"""

import base64
import hashlib
import secrets
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings


class DecryptionError(Exception):
    """Raised when AES-256-GCM decryption or authentication tag verification fails."""


# Unambiguous uppercase alphanumeric alphabet (excludes 0, O, 1, I)
_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def encrypt_text(
    plaintext: str,
    aad: str = "",
    key: Optional[bytes] = None,
) -> tuple[str, str]:
    """
    Encrypt UTF-8 plaintext using AES-256-GCM with a fresh 96-bit random nonce.
    Returns (base64_ciphertext_with_tag, base64_nonce).
    """
    if not isinstance(plaintext, str):
        raise ValueError("Plaintext must be a string.")
    aes_key = key if key is not None else settings.SAFEVOICE_AES_KEY
    if len(aes_key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key.")

    nonce = secrets.token_bytes(12)
    aesgcm = AESGCM(aes_key)
    aad_bytes = aad.encode("utf-8") if aad else None
    ct = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad_bytes)
    return base64.b64encode(ct).decode("ascii"), base64.b64encode(nonce).decode("ascii")


def decrypt_text(
    ciphertext_b64: str,
    nonce_b64: str,
    aad: str = "",
    key: Optional[bytes] = None,
) -> str:
    """
    Decrypt AES-256-GCM ciphertext and verify integrity tag.
    Raises DecryptionError on tampering, wrong key, or malformed input.
    """
    aes_key = key if key is not None else settings.SAFEVOICE_AES_KEY
    try:
        ct = base64.b64decode(ciphertext_b64.encode("ascii"), validate=True)
        nonce = base64.b64decode(nonce_b64.encode("ascii"), validate=True)
        if len(nonce) != 12:
            raise DecryptionError("Invalid nonce length.")
        aesgcm = AESGCM(aes_key)
        aad_bytes = aad.encode("utf-8") if aad else None
        plaintext_bytes = aesgcm.decrypt(nonce, ct, aad_bytes)
        return plaintext_bytes.decode("utf-8")
    except InvalidTag as exc:
        raise DecryptionError("Ciphertext authentication failed (data may have been modified).") from exc
    except DecryptionError:
        raise
    except Exception as exc:
        raise DecryptionError("Failed to decrypt protected content.") from exc


def generate_tracking_code() -> str:
    """
    Generate a high-entropy anonymous tracking code (16 chars from 32-char alphabet = 80 bits).
    Formatted as SV-XXXX-XXXX-XXXX-XXXX for readability.
    """
    groups = ["".join(secrets.choice(_CODE_ALPHABET) for _ in range(4)) for _ in range(4)]
    return "SV-" + "-".join(groups)


def normalize_tracking_code(code: str) -> str:
    """Normalize user-entered tracking code for consistent hashing."""
    return code.strip().upper()


def hash_tracking_code(code: str) -> str:
    """Return SHA-256 hex digest of a normalized tracking code."""
    normalized = normalize_tracking_code(code)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def generate_case_ref() -> str:
    """Generate a non-sequential case reference like SV-A7C91F."""
    suffix = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(6))
    return f"SV-{suffix}"
