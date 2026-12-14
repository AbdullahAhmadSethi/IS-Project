# Security Architecture — SafeVoice

## 1. CIA Triad Alignment

| Security Goal | How SafeVoice Achieves It |
|---|---|
| **Confidentiality** | Complaint descriptions, committee/reporter messages, and TOTP secrets are encrypted at rest using **AES-256-GCM** with keys stored outside SQLite/PostgreSQL. Tracking codes are generated with `secrets` and stored only as **SHA-256** hashes. Committee members can only view cases explicitly assigned to them. |
| **Integrity** | **Watch the Watchers** chains every audit event with **HMAC-SHA256** over deterministic JSON (`sequence_number`, `case_ref`, `actor_alias`, `actor_role`, `action`, `success`, `details_summary`, `timestamp`, `prev_hash`) and persists the latest chain head in a protected external checkpoint file. **AES-256-GCM** authentication tags detect any ciphertext modification. |
| **Availability** | Persistent sliding-window **rate limiting** protects tracking lookups (10 attempts / 5 min -> 10 min lock), complaint submissions (5 / 10 min), logins (5 / 10 min -> 15 min lock), and MFA verification (5 failures -> 15 min lock). Request payloads are capped at 1 MB (`DATA_UPLOAD_MAX_MEMORY_SIZE`). |

---

## 2. Cryptographic Controls

### AES-256-GCM (`complaints/crypto.py`)
- Uses `cryptography.hazmat.primitives.ciphers.aead.AESGCM` with a 32-byte key loaded from `SAFEVOICE_AES_KEY`.
- Generates a fresh 12-byte (96-bit) nonce via `secrets.token_bytes(12)` on every encryption.
- Binds `case_ref` (or `mfa:<user_id>`) as Additional Authenticated Data (`aad`) so ciphertext cannot be transplanted between records.
- Decryption happens **only after** server-side authorization checks pass; any tampering raises `DecryptionError` (`InvalidTag`), which is caught safely and logged as a `DECRYPTION_ERROR` `SecurityEvent`.

### HMAC-SHA256 Audit Chain — Watch the Watchers (`complaints/audit.py`)
- Uses a separate 32-byte key (`SAFEVOICE_AUDIT_HMAC_KEY`) stored outside the database.
- `record_audit_event()` locks the singleton `AuditCheckpoint` row with `select_for_update()` inside `transaction.atomic()` to assign strictly monotonic `sequence_number` values (`1, 2, 3, ...`).
- Each `AuditEvent` stores `prev_hash` (genesis uses `'0' * 64`) and `event_hash = HMAC-SHA256(key, canonical_json)`.
- The latest `(sequence_number, event_hash)` and its `checkpoint_hmac` are written to `SAFEVOICE_CHECKPOINT_FILE` (`secrets/audit_checkpoint.json` locally) outside SQLite.
- `verify_audit_chain()` checks:
  1. Monotonic sequence numbers with no gaps or reordering.
  2. `prev_hash` linkage across every adjacent pair.
  3. Recomputed HMAC-SHA256 for every event.
  4. Consistency with `AuditCheckpoint` and the external protected checkpoint file (detecting tail deletion).
- **Important Trust Model Clarification**: HMAC verification is performed by the application using its protected secret (`SAFEVOICE_AUDIT_HMAC_KEY`). This provides **tamper evidence** against database modification or unauthorized row deletion, **not** independent cryptographic proof against an attacker who compromises the entire application server and obtains both the database and the HMAC key.

---

## 3. Access Control & Authentication

- **Deny-by-Default (`complaints/permissions.py`)**: All committee and admin views require `@committee_mfa_required` or `@admin_mfa_required`, which verify both Django session authentication and `request.session["mfa_verified_user_id"] == str(request.user.pk)`.
- **Object-Level Authorization (Anti-IDOR)**: `get_authorized_complaint()` verifies that the requesting user is either an Administrator or has an active `ComplaintAssignment` for the UUID-keyed complaint. Unauthorized attempts are denied with HTTP 403 and logged as both an `AuditEvent` (`UNAUTHORIZED_ACCESS`, `success=False`) and a `SecurityEvent` (`IDOR_ATTEMPT`).
- **TOTP MFA (`complaints/mfa.py`)**: Uses `pyotp` (RFC 6238, 6-digit codes, `valid_window=1`) with QR-code enrollment (`qrcode`) and 8 hashed one-time recovery codes. Arbitrary 6-digit codes are rejected.
- **SQL Injection & XSS Prevention**: All database queries use Django ORM parameterized queries; all template output is auto-escaped by Django's template engine.

---

## 4. OWASP Top 10 (2021) Mapping

*(Using OWASP Top 10:2021 consistently as referenced in the project proposal.)*

| OWASP Top 10:2021 Category | SafeVoice Control |
|---|---|
| **A01:2021 – Broken Access Control** | Role-based (`CommitteeUser.role`) and object-level (`ComplaintAssignment`) checks in `get_authorized_complaint()`, deny-by-default decorators, UUID primary keys. |
| **A02:2021 – Cryptographic Failures** | AES-256-GCM encryption of descriptions, messages, and TOTP secrets; fresh nonces; external keys; SHA-256 hashing of tracking codes. |
| **A03:2021 – Injection** | Django ORM parameterized queries; server-side form validation; Django template HTML auto-escaping. |
| **A07:2021 – Identification & Authentication Failures** | PBKDF2/Django password hashing (min 10 chars), mandatory TOTP MFA, login & MFA rate limiting/lockout, 80-bit tracking codes. |
| **A09:2021 – Security Logging & Monitoring Failures** | Watch the Watchers HMAC-SHA256 chained audit log + `SecurityEvent` monitoring + `Verify Audit Log Integrity` verifier. |
