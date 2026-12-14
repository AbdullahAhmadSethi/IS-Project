"""
TOTP-based Multi-Factor Authentication (MFA) for SafeVoice Committee & Admin accounts.

Uses standard RFC 6238 TOTP via `pyotp`, QR code generation via `qrcode`,
AES-256-GCM encryption for storing the TOTP secret, and hashed one-time recovery codes.
"""

import base64
import hashlib
import hmac
import io
import secrets
from datetime import timedelta

import pyotp
import qrcode
from django.utils import timezone

from .audit import log_security_event
from .crypto import decrypt_text, encrypt_text
from .models import CommitteeUser, MFAConfig, SecurityEvent

MFA_MAX_FAILED_ATTEMPTS = 5
MFA_LOCKOUT_MINUTES = 15


def _hash_recovery_code(code: str) -> str:
    normalized = code.strip().upper()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def generate_mfa_enrollment(user: CommitteeUser) -> tuple[str, str, list[str]]:
    """
    Create or reset pending TOTP enrollment for a committee user.
    Returns (otpauth_uri, base64_png_qr, plaintext_recovery_codes).
    """
    secret = pyotp.random_base32()
    ct, nonce = encrypt_text(secret, aad=f"mfa:{user.pk}")

    recovery_codes = [
        f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
        for _ in range(8)
    ]
    recovery_hashes = [_hash_recovery_code(c) for c in recovery_codes]

    MFAConfig.objects.update_or_create(
        user=user,
        defaults={
            "secret_ciphertext": ct,
            "secret_nonce": nonce,
            "recovery_code_hashes": recovery_hashes,
            "enrolled_at": None,
            "failed_attempts": 0,
            "locked_until": None,
        },
    )

    totp = pyotp.TOTP(secret)
    otpauth_uri = totp.provisioning_uri(name=user.username, issuer_name="SafeVoice")

    qr = qrcode.QRCode(version=1, box_size=6, border=2)
    qr.add_data(otpauth_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#102D50", back_color="#FFFFFF")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    qr_b64 = base64.b64encode(buf.getvalue()).decode("ascii")

    return otpauth_uri, qr_b64, recovery_codes


def verify_mfa_token(user: CommitteeUser, code: str, *, complete_enrollment: bool = False) -> tuple[bool, str]:
    """
    Verify a 6-digit TOTP code or a one-time recovery code.
    Enforces rate limiting / lockout on repeated failures.
    Returns (is_valid, error_message).
    """
    config = getattr(user, "mfa_config", None)
    if config is None:
        return False, "MFA is not configured for this account."

    now = timezone.now()
    if config.locked_until and config.locked_until > now:
        remaining = int((config.locked_until - now).total_seconds() // 60) + 1
        return False, f"Too many failed MFA attempts. Account locked for {remaining} minute(s)."

    cleaned = code.strip().upper().replace(" ", "")
    secret = decrypt_text(config.secret_ciphertext, config.secret_nonce, aad=f"mfa:{user.pk}")
    totp = pyotp.TOTP(secret)

    # 1. Check 6-digit TOTP code (must be strictly 6 digits)
    is_valid = False
    if cleaned.isdigit() and len(cleaned) == 6:
        is_valid = totp.verify(cleaned, valid_window=1)

    # 2. Check one-time recovery code (only after enrollment)
    used_recovery_idx = None
    if not is_valid and not complete_enrollment and len(cleaned) >= 8:
        candidate_hash = _hash_recovery_code(cleaned)
        for idx, stored_hash in enumerate(config.recovery_code_hashes):
            if hmac.compare_digest(candidate_hash, stored_hash):
                is_valid = True
                used_recovery_idx = idx
                break

    if is_valid:
        if used_recovery_idx is not None:
            hashes = list(config.recovery_code_hashes)
            hashes.pop(used_recovery_idx)
            config.recovery_code_hashes = hashes
        config.failed_attempts = 0
        config.locked_until = None
        config.last_verified_at = now
        if complete_enrollment:
            config.enrolled_at = now
            user.is_mfa_enabled = True
            user.save(update_fields=["is_mfa_enabled"])
        config.save()
        return True, ""

    # Failed attempt handling
    config.failed_attempts += 1
    if config.failed_attempts >= MFA_MAX_FAILED_ATTEMPTS:
        config.locked_until = now + timedelta(minutes=MFA_LOCKOUT_MINUTES)
        config.save(update_fields=["failed_attempts", "locked_until"])
        log_security_event(
            event_type="MFA_LOCKED",
            severity=SecurityEvent.Severity.CRITICAL,
            actor_username=user.username,
            description=f"MFA locked for {user.username} after {config.failed_attempts} failed attempts.",
        )
        return False, f"Too many failed MFA attempts. Locked for {MFA_LOCKOUT_MINUTES} minutes."

    config.save(update_fields=["failed_attempts"])
    log_security_event(
        event_type="MFA_FAILED",
        severity=SecurityEvent.Severity.WARNING,
        actor_username=user.username,
        description=f"Failed MFA verification for {user.username} (attempt {config.failed_attempts}).",
    )
    return False, "Invalid authenticator or recovery code."
