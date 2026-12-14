# SafeVoice — Complete Viva Defense Sheet (CS-353 Information Security)

**Team Members & Roles (from Proposal)**
1. **Saim Abbasi (CMS: 544102)** — *Backend and Access Control*
2. **Maira Qamar (CMS: 551768)** — *Application and Workflow*
3. **Abdullah Ahmad (CMS: 541476)** — *Security Engineering*

> **Golden Rule for the Viva:** Never claim SafeVoice is "100% unhackable." Every security mechanism has a clear threat model and honest boundaries. Knowing the **exact file**, **exact algorithm**, and **honest limitation** is what impresses an Information Security instructor.

---

## 1. 30-Second Opening Pitch (Anyone Can Say This)

> "SafeVoice is an anonymous, tamper-evident university complaint reporting system. A student can report harassment, bullying, or misconduct **without creating an account or entering any personal details**, and receives a one-time high-entropy tracking code. Complaint descriptions and replies are encrypted at rest with **AES-256-GCM**, committee accounts require **TOTP Two-Factor Authentication** and **case-level authorization** to block IDOR, and our signature feature—**Watch the Watchers**—logs every committee access in an **HMAC-SHA256 chained audit trail** so reporters can verify that no one tampered with or hid access records."

---

## 2. Quick Speaker Routing (Who Answers What?)

When Ms. Hirra Anwar asks a question, use this instant routing rule:
- **Database, Models, Login, RBAC, IDOR, Tracking Verification** -> **Saim Abbasi**
- **Submission Flow, Tracking Page, Dashboards, Status/Replies, STRIDE, UI/UX** -> **Maira Qamar**
- **AES-256-GCM, Watch the Watchers (HMAC Chain), MFA, Rate Limiting, SQLi/XSS, Security Demos** -> **Abdullah Ahmad**

---

## 3. Individual Questions & Prepared Answers (By Member)

### Saim Abbasi (CMS: 544102) — *Backend & Access Control*
**Expected Individual Questions from Mam:**

1. **Q (Saim): Walk me through your database schema. Why did you use `UUIDField` for `Complaint` instead of Django's default auto-incrementing ID?**
   - **Answer:** In `complaints/models.py`, `Complaint.id` is a `UUIDField(default=uuid.uuid4)`. Sequential IDs (`1, 2, 3`) let an attacker guess valid complaint URLs. UUIDs prevent enumeration, and we pair that with `get_authorized_complaint()` in `complaints/permissions.py` as the real server-side access control.
2. **Q (Saim): How do you guarantee a Committee Member cannot open an unassigned complaint?**
   - **Answer:** Every complaint route calls `get_authorized_complaint(user, complaint_id)` before decrypting anything. It checks `user.is_admin_role` or an active `ComplaintAssignment(complaint=complaint, committee_member=user, is_active=True)`. If false, it logs `UNAUTHORIZED_ACCESS` + `IDOR_ATTEMPT` and raises `PermissionDenied` (HTTP 403).
3. **Q (Saim): How is the tracking code verified without storing it in plaintext?**
   - **Answer:** `TrackingCredential` stores only `code_hash` (the 64-character SHA-256 hex digest). When a reporter enters a code on `/track/`, we normalize it (`strip().upper()`), hash it with `hash_tracking_code()`, and query `TrackingCredential.objects.filter(code_hash=candidate_hash)`.
4. **Q (Saim): What happens if a committee member passes password login and tries to jump straight to `/committee/dashboard/` by typing the URL?**
   - **Answer:** `@committee_mfa_required` in `complaints/permissions.py` checks **both** `request.user.is_authenticated` and `request.session.get("mfa_verified_user_id") == str(request.user.pk)`. Without MFA, they are redirected back to `/committee/mfa/enroll/` or `/committee/mfa/verify/`.
5. **Q (Saim): How do you prevent ordinary users or code bugs from modifying or deleting `AuditEvent` rows?**
   - **Answer:** In `complaints/models.py`, `AuditEvent.save()` raises `PermissionError` if `not self._state.adding` (blocking updates), and `AuditEvent.delete()` always raises `PermissionError`. Also, `AuditEvent.complaint` uses `on_delete=models.PROTECT`.

---

### Maira Qamar (CMS: 551768) — *Application & Workflow*
**Expected Individual Questions from Mam:**

1. **Q (Maira): How does the anonymous submission flow work, and how do you ensure the tracking code is shown only once?**
   - **Answer:** In `complaints/views.py`, `submit_complaint()` collects only `category`, `title`, and `description` (zero PII). It encrypts the description, saves the `code_hash`, puts the plaintext code in `request.session["once_tracking_code"]`, and redirects to `submission_confirmation()`. That view calls `.pop("once_tracking_code", None)`, so refreshing the page redirects to `/track/` and never shows the code again.
2. **Q (Maira): What can a reporter see on `/track/`, and does viewing their Access History create a new audit event?**
   - **Answer:** They see their decrypted complaint, decrypted two-way messages, and the **Watch the Watchers** table (`actor_alias`, `actor_role`, `action`, `timestamp`, `success` — never IPs, passwords, or internal secrets). Viewing `/track/` only reads `AuditEvent`s and **never** calls `record_audit_event()`, which is verified by `test_actions_create_events_and_reporter_viewing_does_not`.
3. **Q (Maira): What is the difference between the Committee Dashboard and the Admin Dashboard?**
   - **Answer:** In `committee_views.py`, `committee_dashboard()` filters complaints strictly by `assignments__committee_member=request.user, assignments__is_active=True`. In `admin_views.py`, `admin_dashboard()` shows complaint **metadata** (case ref, category, title, status, assignments) so admins can triage and assign cases, manage accounts/roles, view `SecurityEvent`s, and run `/admin-panel/audit-verify/`.
4. **Q (Maira): Can you explain one threat from your STRIDE Threat Model and how SafeVoice mitigates it?**
   - **Answer:** *(Pick Repudiation or Information Disclosure)* For **Repudiation**, a committee member might deny opening or altering a complaint. SafeVoice mitigates this because `get_authorized_complaint()` centralizes all access and records an HMAC-chained `AuditEvent` before returning the complaint. For **Information Disclosure**, descriptions and replies are encrypted with AES-256-GCM and only assigned members can trigger decryption.
5. **Q (Maira): Is the complaint `title` encrypted? Why or why not?**
   - **Answer:** No—only `description` and `ComplaintResponse.message` are encrypted, while `category`, `status`, and `title` remain normal metadata so the admin dashboard can list and assign cases without decrypting sensitive details. We instruct reporters in `submit.html` not to put personal details in the title.

---

### Abdullah Ahmad (CMS: 541476) — *Security Engineering*
**Expected Individual Questions from Mam:**

1. **Q (Abdullah): Explain how AES-256-GCM works in `complaints/crypto.py` and why you chose it over AES-CBC.**
   - **Answer:** `AESGCM` provides **AEAD** (confidentiality + 128-bit integrity tag). Every call to `encrypt_text()` generates a fresh 12-byte nonce via `secrets.token_bytes(12)` and binds `aad=case_ref` so ciphertext cannot be copied between cases. If someone flips a single bit in SQLite, `decrypt_text()` catches `InvalidTag` and raises `DecryptionError`.
2. **Q (Abdullah): How does Watch the Watchers catch editing, middle deletion, reordering, AND deleting the latest event?**
   - **Answer:** In `complaints/audit.py`, each `AuditEvent` computes `HMAC-SHA256(SAFEVOICE_AUDIT_HMAC_KEY, canonical_json)` including `sequence_number` and `prev_hash`. Editing breaks the HMAC; mid-deletion/reordering breaks `sequence_number` (`1..N`) and `prev_hash`; and **tail deletion** (deleting the latest row) is caught by comparing the last DB row against the external protected file `secrets/audit_checkpoint.json` (which itself has a `checkpoint_hmac`).
3. **Q (Abdullah): Is your audit log tamper-proof?**
   - **Answer:** No, it is **tamper-evident**. It detects database-only tampering, but because the server holds `SAFEVOICE_AUDIT_HMAC_KEY`, an attacker who compromises the entire server and steals both the DB and the key could rebuild the chain.
4. **Q (Abdullah): How does your TOTP MFA work, and how do you stop brute-force on MFA or tracking codes?**
   - **Answer:** `complaints/mfa.py` uses `pyotp` (RFC 6238, 6-digit codes, `valid_window=1`) with AES-GCM-encrypted TOTP secrets, QR enrollment, and 8 SHA-256 hashed recovery codes; 5 failed MFA attempts lock the account for 15 minutes. For tracking codes, `complaints/ratelimit.py` uses `RateLimitEntry` (10 lookups / 5 min -> 10 min lock), plus 80-bit tracking codes ($32^{16} = 2^{80}$).
5. **Q (Abdullah): Show/explain your 5 Security Demos and your Bandit / `pip-audit` results.**
   - **Answer:** `/security-demo/` (enabled only when `SAFEVOICE_ENABLE_SECURITY_DEMO=True`) demonstrates IDOR, SQLi, AES-256-GCM exposure/tampering, HMAC audit tampering, and rate limiting. Bandit reported 0 High, 1 Medium (`demo_views.py:64` intentional isolated SQLi demo), 1 Low (`settings.py:63` DEBUG-only fallback). `pip-audit` reported 0 vulnerabilities in app packages (21 only in venv's bundled `pip`/`setuptools`).

---

## 4. Ownership and Code Map (Quick Reference)

### Member 1: Saim Abbasi (CMS: 544102) — Backend & Access Control
**What you own:** Database models, committee authentication, RBAC, case-level authorization (anti-IDOR), and tracking-code verification.

- **Key Files to Know:**
  - `complaints/models.py`:
    - `CommitteeUser` (extends `AbstractUser` with `role` = `MEMBER` or `ADMIN`, `display_alias`, `is_mfa_enabled`).
    - `Complaint` (uses `UUIDField` primary key instead of auto-increment integer `1, 2, 3` so IDs cannot be guessed; stores `description_ciphertext` + `description_nonce`).
    - `TrackingCredential` (stores only `code_hash` — 64-char SHA-256 hex digest, never plaintext).
    - `ComplaintAssignment` (maps `complaint` ↔ `committee_member` with a `UniqueConstraint`).
  - `complaints/permissions.py`:
    - `@committee_mfa_required`: checks `request.user.is_authenticated` **and** `request.session["mfa_verified_user_id"] == str(request.user.pk)`.
    - `@admin_mfa_required`: checks `user.is_admin_role`; logs `UNAUTHORIZED_ADMIN_ACCESS` and raises `PermissionDenied` (HTTP 403) otherwise.
    - `get_authorized_complaint()`: centralized gatekeeper. Checks `user.is_admin_role` or active `ComplaintAssignment`. If unauthorized, logs `AuditEvent(UNAUTHORIZED_ACCESS, success=False)` + `SecurityEvent(IDOR_ATTEMPT)` and raises `PermissionDenied` **before** decryption.

---

### Member 2: Maira Qamar (CMS: 551768) — Application & Workflow
**What you own:** Anonymous submission, one-time tracking code UX, tracking & two-way encrypted replies, committee dashboard, admin dashboard, and STRIDE threat model.

- **Key Files to Know:**
  - `complaints/views.py`:
    - `submit_complaint()`: validates input, encrypts description with AES-256-GCM, hashes tracking code with SHA-256, stores plaintext tracking code in `request.session["once_tracking_code"]`, and redirects to `submission_confirmation()`.
    - `submission_confirmation()`: uses `.pop()` so the tracking code is displayed **exactly once**. Refreshing redirects away.
    - `track_complaint()`: looks up `TrackingCredential` by `code_hash`, decrypts description & responses, renders **Watch the Watchers** `AuditEvent`s chronologically, and handles encrypted anonymous replies. **Viewing this page never creates a new `AuditEvent`.**
  - `complaints/committee_views.py` & `complaints/admin_views.py`:
    - `committee_dashboard()`: filters `Complaint.objects.filter(assignments__committee_member=request.user, assignments__is_active=True)`.
    - `admin_dashboard()`: shows complaint metadata (titles/status/assignments—not decrypted descriptions), user management, security events, and links to `admin_audit_verify`.
  - `THREAT_MODEL.md`: STRIDE table (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege).

---

### Member 3: Abdullah Ahmad (CMS: 541476) — Security Engineering
**What you own:** AES-256-GCM encryption, Watch the Watchers HMAC-SHA256 audit chain + external checkpoint, TOTP MFA, rate limiting, and the 5 Before/After security demos.

- **Key Files to Know:**
  - `complaints/crypto.py`:
    - `encrypt_text()` / `decrypt_text()`: uses `cryptography.hazmat.primitives.ciphers.aead.AESGCM` with a 32-byte key (`SAFEVOICE_AES_KEY`), a fresh 12-byte nonce (`secrets.token_bytes(12)`), and `aad=case_ref`.
    - `generate_tracking_code()`: 16 characters from a 32-char unambiguous alphabet (`SV-XXXX-XXXX-XXXX-XXXX`), giving **80 bits of entropy** ($32^{16} = 2^{80}$).
  - `complaints/audit.py`:
    - `record_audit_event()`: locks singleton `AuditCheckpoint` (`select_for_update()`) inside `transaction.atomic()`, computes canonical deterministic JSON (`sort_keys=True, separators=(",", ":")`), computes `HMAC-SHA256` with `SAFEVOICE_AUDIT_HMAC_KEY`, saves `AuditEvent`, and writes `secrets/audit_checkpoint.json` outside SQLite.
    - `verify_audit_chain()`: checks sequence continuity (`1..N`), `prev_hash` links, recomputed HMACs, DB `AuditCheckpoint`, and external `audit_checkpoint.json`. Returns `VERIFIED`, `FAILED`, or `ERROR`.
  - `complaints/mfa.py`:
    - `generate_mfa_enrollment()` & `verify_mfa_token()`: RFC 6238 6-digit TOTP (`pyotp`), base64 PNG QR code (`qrcode`), 8 SHA-256 hashed one-time recovery codes, and 5-attempt / 15-minute lockout.
  - `complaints/ratelimit.py` & `complaints/demo_views.py`:
    - DB-backed `RateLimitEntry` sliding window + 5 isolated Before/After demos at `/security-demo/`.

---

## 5. Tricky Viva Questions & How to Defend Them

### A. Cryptography & Encryption (AES-256-GCM & Hashing)

**Q1: Why did you use AES-256-GCM instead of AES-CBC or Fernet?**
> **Answer:** AES-256-GCM is an **AEAD (Authenticated Encryption with Associated Data)** cipher. Unlike plain AES-CBC, GCM provides **both confidentiality and integrity/authenticity** via a 128-bit authentication tag. If anyone modifies a single bit of the ciphertext in SQLite, `AESGCM.decrypt()` immediately raises `InvalidTag` (which we catch as `DecryptionError`) instead of returning corrupted plaintext.

**Q2: What is the nonce, and what happens if you reuse a nonce in AES-GCM?**
> **Answer:** A nonce ("number used once") is a 12-byte (96-bit) random value generated fresh via `secrets.token_bytes(12)` for every encryption. Reusing a nonce with the same key in GCM is catastrophic because it allows an attacker to XOR two ciphertexts and recover the authentication key. That is why `encrypt_text()` always generates a brand-new 12-byte nonce and stores it alongside the ciphertext.

**Q3: Why did you pass `aad=case_ref` into AES-GCM?**
> **Answer:** `aad` (Additional Authenticated Data) binds the ciphertext to that specific complaint's `case_ref` (or `mfa:<user_id>` for TOTP secrets). Even though `case_ref` is not encrypted, GCM includes it in the authentication tag—so an attacker cannot copy an encrypted blob from Case A into Case B in the database without failing verification.

**Q4: Why did you hash tracking codes with SHA-256 instead of bcrypt/PBKDF2, while using PBKDF2 for user passwords?**
> **Answer:** User passwords are low-entropy and chosen by humans, so they need a slow key-stretching hash (Django's PBKDF2). In contrast, our tracking codes are generated by `secrets` with **80 bits of uniform random entropy** ($2^{80}$ possibilities), making offline brute-force infeasible even with fast SHA-256—and SHA-256 allows deterministic O(1) indexed database lookup (`code_hash`).

**Q5: Where are your encryption and HMAC keys stored? What if someone steals `db.sqlite3`?**
> **Answer:** Both `SAFEVOICE_AES_KEY` and `SAFEVOICE_AUDIT_HMAC_KEY` are stored in environment variables (`.env` locally, environment secrets in Render), **never** inside SQLite/PostgreSQL. If an attacker steals `db.sqlite3`, they only see base64 ciphertext, nonces, and SHA-256 hashes—they cannot decrypt complaint descriptions or forge valid audit HMACs.

---

### B. Watch the Watchers (Chained HMAC-SHA256 Audit Log)

**Q6: How does Watch the Watchers detect if an admin deletes the *latest* (most recent) audit event?**
> **Answer:** If you only chain hashes inside the database, deleting the very last row leaves the remaining chain internally consistent! To catch **tail deletion**, SafeVoice maintains an external protected checkpoint file (`secrets/audit_checkpoint.json`) outside SQLite, protected with its own `checkpoint_hmac`. `verify_audit_chain()` compares the last DB row's `sequence_number` and `event_hash` against this external file—if they don't match, verification returns **FAILED**.

**Q7: What if two committee members open different complaints at the exact same millisecond? Won't the hash chain race and break?**
> **Answer:** No, because `record_audit_event()` wraps the append in `transaction.atomic()` and locks the singleton `AuditCheckpoint` row with `select_for_update()`. Only one transaction can read `latest_sequence`, compute `prev_hash`, and advance the chain at a time.

**Q8: Why did you use `json.dumps(..., sort_keys=True, separators=(",", ":"))`?**
> **Answer:** HMAC-SHA256 operates on exact bytes. If dictionary key order or whitespace changes between creation and verification, the HMAC would fail. Deterministic JSON serialization (`sort_keys=True`, compact separators, UTC ISO-8601 timestamp without microseconds) guarantees the exact same byte string is hashed every time.

**Q9: Isn't your audit log "tamper-proof"?**
> **Answer (IMPORTANT — shows maturity!):** No—it is **tamper-evident**, not tamper-proof. Because the application server holds `SAFEVOICE_AUDIT_HMAC_KEY`, it detects database-only tampering (e.g., an insider editing or deleting SQLite rows). However, if an attacker compromises the entire server and steals both the database **and** `SAFEVOICE_AUDIT_HMAC_KEY`, they could recompute a valid chain. We documented this honestly in `SECURITY_ARCHITECTURE.md` and `KNOWN_LIMITATIONS.md`.

**Q10: Does viewing the Access History page as a reporter create a new audit event?**
> **Answer:** No. `track_complaint()` only reads `AuditEvent.objects.filter(complaint=complaint)` and runs `verify_audit_chain()` when requested; it never calls `record_audit_event()`. This is verified by `test_actions_create_events_and_reporter_viewing_does_not`.

---

### C. Access Control, IDOR & Authentication (MFA)

**Q11: How do you prevent IDOR (Insecure Direct Object Reference)?**
> **Answer:** Two layers:
> 1. **UUID Primary Keys** (`uuid.uuid4`) instead of predictable integers (`1, 2, 3`), so URLs like `/committee/complaints/<uuid>/` cannot be enumerated.
> 2. **Server-side Object-Level Authorization**: Every view that touches a complaint calls `get_authorized_complaint()`, which checks `ComplaintAssignment(complaint=complaint, committee_member=user, is_active=True)` (or `is_admin_role`) **before** decrypting anything. Unauthorized requests get HTTP 403 and log both an `AuditEvent` and a `SecurityEvent`.

**Q12: What if a committee member logs in with username & password, then manually types `/committee/dashboard/` in the URL bar without completing MFA?**
> **Answer:** They are blocked! `@committee_mfa_required` checks **both** `request.user.is_authenticated` and `request.session["mfa_verified_user_id"] == str(request.user.pk)`. Until they pass `mfa_enroll` or `mfa_verify`, every protected route redirects them back to MFA.

**Q13: Does your TOTP MFA require internet access to verify 6-digit codes?**
> **Answer:** No. TOTP (RFC 6238) is time-based using a shared secret (`pyotp.TOTP(secret)`) and the device clock (`valid_window=1` allows ±30 seconds drift). Both the phone authenticator app and our local Django server compute the same 6-digit code offline.

**Q14: Why didn't you put MFA on anonymous reporters?**
> **Answer:** Requiring an authenticator app or account for reporters would break anonymity and create a barrier to reporting. Instead, reporters use a one-time 80-bit tracking code, protected by rate limiting on `/track/`.

---

### D. Injection, XSS, Availability & Deployment

**Q15: How do you prevent SQL Injection and XSS?**
> **Answer:**
> - **SQLi**: All production queries use Django ORM's parameterized queries (values are bound as SQL parameters, never concatenated into SQL strings).
> - **XSS**: Django's template engine auto-escapes HTML variables (`<script>` becomes `&lt;script&gt;`), tested in `test_sqli_and_xss_payloads_safely_handled`.

**Q16: Why did you build rate limiting with a database table (`RateLimitEntry`) instead of Redis?**
> **Answer:** To keep the project zero-dependency and easy to run locally on Windows without installing Redis, while still persisting across requests and multiple Gunicorn workers in production. It enforces sliding-window limits on `/submit/` (5/10m), `/track/` (10/5m → 10m lock), `/committee/login/` (5/10m → 15m lock), and MFA (5 failures → 15m lock).

**Q17: What did Bandit and `pip-audit` find? Did they find any issues?**
> **Answer (Honest reporting):**
> - **Bandit**: 0 High issues; 1 Medium (`B608` in `complaints/demo_views.py:64`, which is our intentional isolated in-memory SQLite string query used *only* to demonstrate how vulnerable SQLi works in `/security-demo/`); 1 Low (`B105` in `settings.py` for the `DEBUG=True`-only fallback `SECRET_KEY`).
> - **`pip-audit`**: 0 vulnerabilities in our application packages (`Django 5.2.20`, `cryptography 51.0.1`, `pyotp`, `qrcode`, etc.); 21 advisories only in the virtual environment's bundled `pip 24.0` and `setuptools 65.5.0` packaging tools.

---

## 6. Live Presentation Checklist (Exact Commands & Accounts)

Run these commands in PowerShell before your presentation starts:
```powershell
cd "d:\IS PROJECT"
.\.venv\Scripts\python.exe manage.py test -v 2
.\.venv\Scripts\python.exe manage.py runserver
```

**Seeded Fictional Demo Accounts (`manage.py seed_demo`):**
- **Admin:** `admin_demo` / `SafeVoiceAdmin#2026`
- **Committee Member A:** `committee_a` / `SafeVoiceMemberA#2026`
- **Committee Member B:** `committee_b` / `SafeVoiceMemberB#2026`
- **Demo Complaint (`SV-DU9QW4`) Tracking Code:** `SV-U39U-YU8R-QZTD-J8EZ`

**Recommended 5-Minute Live Demo Flow:**
1. **Home (`/`)** → Show SafeVoice branding & CIA summary.
2. **Submit (`/submit/`)** → Submit a sample complaint → Show one-time tracking code (`SV-...`) → Refresh to prove it disappears.
3. **Committee Login (`/committee/login/`)** → Log in as `committee_a` → Show QR MFA enrollment/verification → Open assigned case → Update status & reply.
4. **Track (`/track/`)** → Enter tracking code → Show decrypted reply + **Watch the Watchers** table → Click **Verify Access History** (`VERIFIED`).
5. **Admin (`/admin-panel/` & `/admin-panel/audit-verify/`)** → Show security events & click **Verify Audit Log Integrity**.
6. **Security Demo (`/security-demo/`)** → Run the 5 Before/After demos (IDOR, SQLi, AES-256-GCM, Audit Tampering, Brute-Force).
