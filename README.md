# SafeVoice — Anonymous, Tamper-Evident University Complaint Reporting System

**CS-353 Information Security Semester Project**

SafeVoice is a full-stack Django web application that allows university students to report harassment, bullying, and misconduct **anonymously** without creating an account, track their case using a high-entropy private code, exchange encrypted messages with an assigned committee, and verify who accessed their complaint via **Watch the Watchers** (an HMAC-SHA256 chained audit log).

---

## Key Features

- **Anonymous Reporter Portal**: Zero identity fields (no name, registration number, or email). Generates an 80-bit CSPRNG tracking code (`secrets`) shown once; only its SHA-256 hash is stored.
- **AES-256-GCM Encryption at Rest**: Complaint descriptions, committee/reporter messages, and TOTP MFA secrets are encrypted using AES-256-GCM with fresh 96-bit random nonces and authenticated associated data (`aad`).
- **Watch the Watchers (Signature Feature)**: Every committee/admin action (`COMPLAINT_OPENED`, `STATUS_UPDATED`, `RESPONSE_ADDED`, `CASE_ASSIGNED`, `UNAUTHORIZED_ACCESS`) is recorded in an append-only HMAC-SHA256 hash chain with an external protected checkpoint file. Reporters can inspect their access history and click **Verify Access History** to trigger genuine cryptographic verification.
- **TOTP Multi-Factor Authentication**: Mandatory RFC 6238 6-digit authenticator verification + QR-code enrollment + hashed one-time recovery codes + lockout for all Committee Members and Administrators.
- **Strict RBAC & Case-Level Authorization**: Deny-by-default permissions; ordinary Committee Members can only access complaints explicitly assigned to them (IDOR attempts return HTTP 403 and are logged).
- **Availability & Input Security**: Sliding-window rate limiting on tracking-code lookups, submissions, and logins; 1 MB request-size limit; Django ORM parameterized queries; HTML output escaping.

---

## Local Development Guide (Windows)

Local development uses **SQLite** and bundled **Bootstrap 5** assets—no internet connection or external database is required.

### 1. Prerequisites
- Python 3.11+

### 2. Setup & Installation
```powershell
cd "d:\IS PROJECT"
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 3. Configure Environment Variables
Copy `.env.example` to `.env` and generate strong 32-byte keys:
```powershell
Copy-Item .env.example .env
.\.venv\Scripts\python.exe -c "import secrets, base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
```
Set `DJANGO_SECRET_KEY`, `SAFEVOICE_AES_KEY`, and `SAFEVOICE_AUDIT_HMAC_KEY` in `.env`.

### 4. Initialize Database & Seed Fictional Demo Data
```powershell
.\.venv\Scripts\python.exe manage.py migrate
.\.venv\Scripts\python.exe manage.py seed_demo
```

### 5. Run the Local Server
```powershell
.\.venv\Scripts\python.exe manage.py runserver
```
Open `http://127.0.0.1:8000/` in your browser.

### 6. Run Automated Tests
```powershell
.\.venv\Scripts\python.exe manage.py test -v 2
```

---

## Cloud Deployment Guide (Render Free Web Service + Neon Free PostgreSQL)

SafeVoice is pre-configured for HTTPS deployment using **Gunicorn**, **WhiteNoise**, **dj-database-url**, and `render.yaml`.

### 1. Provision Neon Free PostgreSQL
1. Create a free project in [Neon](https://neon.tech/).
2. Copy the PostgreSQL connection string (`postgresql://...?sslmode=require`).

### 2. Deploy on Render
1. Push this repository to GitHub (`.env`, `db.sqlite3`, and `secrets/` are excluded via `.gitignore`).
2. In [Render](https://render.com/), create a **New Web Service** from the repository (or use the `render.yaml` Blueprint).
3. Configure **Environment Variables** in Render:
   - `DJANGO_DEBUG`: `False`
   - `DJANGO_SECRET_KEY`: (50+ random characters)
   - `DJANGO_ALLOWED_HOSTS`: `your-app-name.onrender.com`
   - `DJANGO_CSRF_TRUSTED_ORIGINS`: `https://your-app-name.onrender.com`
   - `DATABASE_URL`: (Neon PostgreSQL connection string)
   - `SAFEVOICE_AES_KEY`: (32-byte base64 key)
   - `SAFEVOICE_AUDIT_HMAC_KEY`: (different 32-byte base64 key)
   - `SAFEVOICE_ENABLE_SECURITY_DEMO`: `False`
4. Render runs `./build.sh` (`pip install -r requirements.txt`, `collectstatic`, `migrate`) and starts Gunicorn:
   ```bash
   gunicorn safevoice_project.wsgi:application --bind 0.0.0.0:$PORT --workers 2
   ```
5. Health check endpoint: `/health/` returns `{"status": "ok", "database": "connected"}`.

> **Persistence Note**: Complaint, response, user, and audit records are stored in Neon PostgreSQL and survive restarts/redeploys. See [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) regarding Render's ephemeral local filesystem for `audit_checkpoint.json`.

---

## Documentation Index
- [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md) — CIA triad, cryptography, Watch the Watchers, MFA, RBAC, and OWASP Top 10:2021 mapping
- [THREAT_MODEL.md](THREAT_MODEL.md) — STRIDE analysis and mitigations
- [TEST_REPORT.md](TEST_REPORT.md) — Automated test suite, Bandit, and pip-audit results
- [DEMO_GUIDE.md](DEMO_GUIDE.md) — Viva walkthrough and 5 Before/After security demos
- [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) — Honest scope and architectural limitations
