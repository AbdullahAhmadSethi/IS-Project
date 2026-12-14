# Threat Model (STRIDE) — SafeVoice

| STRIDE Category | Threat Scenario | SafeVoice Mitigation |
|---|---|---|
| **Spoofing** | Attacker guesses a student's tracking code or logs in as a committee member using stolen credentials. | 80-bit `secrets` tracking codes + lookup rate limiting (10/5m); committee accounts require password + RFC 6238 TOTP MFA (`pyotp`) with 5-attempt lockout. |
| **Tampering** | Insider or DB attacker modifies complaint text, alters an audit log entry, or deletes the latest audit entry to hide access. | AES-256-GCM authentication tags reject ciphertext tampering; Watch the Watchers HMAC-SHA256 chain + external checkpoint detects edits, mid-chain deletions, reordering, and tail deletions. |
| **Repudiation** | Committee member denies opening or modifying a sensitive complaint. | `get_authorized_complaint()` centralizes all access and records an immutable `AuditEvent` (`COMPLAINT_OPENED`, `STATUS_UPDATED`, `RESPONSE_ADDED`) with timestamp and actor alias. |
| **Information Disclosure** | Unassigned committee member accesses another member's case (IDOR); DB file leaked; logs expose complaint text. | Case-level `ComplaintAssignment` check before decryption; AES-256-GCM encryption at rest; zero PII collected; logging configured to never log complaint bodies or tracking codes. |
| **Denial of Service** | Automated flooding of complaint submissions, tracking lookups, or login endpoints. | Persistent sliding-window `RateLimitEntry` checks on submit, track, and login; `DATA_UPLOAD_MAX_MEMORY_SIZE` capped at 1 MB. |
| **Elevation of Privilege** | Committee Member attempts to access Administrator routes (`/admin-panel/`) to assign cases or create accounts. | `@admin_mfa_required` checks `user.is_admin_role` server-side, returns HTTP 403, and logs `UNAUTHORIZED_ADMIN_ACCESS`. |
