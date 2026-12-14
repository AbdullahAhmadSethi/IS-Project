# Viva & Demonstration Guide — SafeVoice

## 1. Fictional Demo Accounts (`python manage.py seed_demo`)

| Role | Username | Password | Safe Alias |
|---|---|---|---|
| Administrator | `admin_demo` | `SafeVoiceAdmin#2026` | Administrator 1 |
| Committee Member | `committee_a` | `SafeVoiceMemberA#2026` | Committee Member A |
| Committee Member | `committee_b` | `SafeVoiceMemberB#2026` | Committee Member B |

> On first login, each account will display a **QR code** and **8 recovery codes** for mandatory TOTP MFA enrollment.

---

## 2. End-to-End Viva Walkthrough

1. **Anonymous Submission**: Visit `/submit/`, submit a complaint with zero PII, and copy the one-time tracking code (`SV-XXXX-XXXX-XXXX-XXXX`). Refreshing `/submit/confirmation/` redirects because the code is shown only once.
2. **Committee Login + MFA**: Visit `/committee/login/`, sign in as `committee_a`, scan the QR code in an authenticator app, and verify the 6-digit TOTP code.
3. **Case Access & Watch the Watchers**: Open the assigned case in `/committee/dashboard/`, update its status, and send an encrypted response.
4. **Reporter Verification**: Visit `/track/`, enter the tracking code, view the decrypted response, inspect **Watch the Watchers — Access History**, and click **Verify Access History** (`VERIFIED: No tampering detected`).
5. **Admin Panel**: Sign in as `admin_demo` -> `/admin-panel/` to assign cases, manage roles, inspect `SecurityEvent` logs, and run **Verify Audit Log Integrity** at `/admin-panel/audit-verify/`.

---

## 3. Five Before-and-After Security Demonstrations (`/security-demo/`)

Available when `SAFEVOICE_ENABLE_SECURITY_DEMO=True` (automatically disabled in production):
1. **IDOR**: Committee Member B attempts to access Member A's case -> Blocked (403) + logged.
2. **SQL Injection**: `' OR '1'='1` tested against isolated vulnerable SQL vs Django ORM + SHA-256 hash.
3. **Database Exposure**: Plaintext vs AES-256-GCM ciphertext, unique nonce, and tag tamper rejection.
4. **Audit Tampering**: Editing an `AuditEvent` breaks the HMAC-SHA256 chain (`FAILED`).
5. **Brute-Force Rate Limiting**: 10+ rapid tracking lookups trigger HTTP 429 lockout.
