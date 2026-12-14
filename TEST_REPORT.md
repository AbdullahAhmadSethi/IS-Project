# Test & Security Audit Report — SafeVoice

## 1. Automated Django Test Suite (`manage.py test -v 2`)

- **Total Tests**: 14
- **Passed**: 14
- **Failed**: 0
- **Skipped**: 0
- **Execution Time**: 38.763s

### Coverage Breakdown
- **Anonymous Reporting (3 tests)**:
  - `test_successful_submission_stores_hash_and_ciphertext` — PASS
  - `test_invalid_submission_rejected` — PASS
  - `test_tracking_code_generation_unique_and_incorrect_code_rejected` — PASS
- **Encryption (2 tests)**:
  - `test_encrypt_decrypt_unique_nonces` — PASS
  - `test_modified_ciphertext_and_wrong_key_rejected` — PASS
- **Access Control & IDOR (3 tests)**:
  - `test_unauthenticated_committee_access_redirected` — PASS
  - `test_assigned_member_can_access_case` — PASS
  - `test_unassigned_member_idor_blocked_and_logged` — PASS
- **Watch the Watchers (3 tests)**:
  - `test_actions_create_events_and_reporter_viewing_does_not` — PASS
  - `test_tampering_mid_deletion_tail_deletion_and_bad_checkpoint_detected` — PASS
  - `test_tail_deletion_and_invalid_checkpoint_detected` — PASS
- **MFA (1 test)**:
  - `test_mfa_flow_and_lockout` — PASS
- **Input Security & Availability (2 tests)**:
  - `test_sqli_and_xss_payloads_safely_handled` — PASS
  - `test_rate_limiting_tracking_login_and_submission` — PASS

---

## 2. Static Analysis (`bandit -r complaints safevoice_project -x complaints/tests.py`)

- **High Severity**: 0
- **Medium Severity**: 1 — `complaints/demo_views.py:64` (`B608`: intentional isolated in-memory SQLite string query used exclusively to demonstrate SQL injection vulnerability vs parameterized ORM).
- **Low Severity**: 1 — `safevoice_project/settings.py:63` (`B105`: `DEBUG`-only fallback `SECRET_KEY` string; production raises `RuntimeError` if `DJANGO_SECRET_KEY` is unset).

---

## 3. Dependency Vulnerability Audit (`pip-audit`)

- **Application Dependencies** (`Django 5.2.20`, `cryptography 51.0.1`, `pyotp 2.12.4`, `qrcode 8.2`, `pillow 13.0.0`, `whitenoise 6.12.0`, `gunicorn 27.0.1`, `dj-database-url 3.1.2`, `psycopg 3.3.9`, `python-dotenv 1.2.4`): **0 known vulnerabilities reported**.
- **Environment Packaging Tools**: `pip-audit` reported 21 advisories in the virtual environment's bundled `pip 24.0` and `setuptools 65.5.0` (non-runtime build tools).
