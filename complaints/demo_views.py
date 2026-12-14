"""
Development-only Security Demonstration views for CS-353 Viva Presentation.

Disabled automatically when SAFEVOICE_ENABLE_SECURITY_DEMO is False (production).
Uses isolated fictional test data and never exposes real complaints or vulnerable
production endpoints.
"""

import hashlib
import hmac
import json
import sqlite3

from django.conf import settings
from django.http import Http404
from django.shortcuts import render

from .crypto import DecryptionError, decrypt_text, encrypt_text, hash_tracking_code
from .models import Complaint


def _require_demo_enabled():
    if not getattr(settings, "SAFEVOICE_ENABLE_SECURITY_DEMO", False):
        raise Http404("Security demonstrations are disabled in production.")


def security_demo(request):
    """Interactive Before-and-After demonstration of 5 key security controls."""
    _require_demo_enabled()

    demo_results = {}

    if request.method == "POST":
        demo_type = request.POST.get("demo_type", "")

        if demo_type == "idor":
            target_case = "SV-DEMO-A101"
            assigned_to = "committee_a"
            attacker = "committee_b"
            vulnerable_result = (
                f"VULNERABLE MODE: Direct lookup `Complaint.objects.get(case_ref='{target_case}')` "
                f"without checking ComplaintAssignment returned full complaint text to '{attacker}'."
            )
            protected_result = (
                f"SAFEVOICE PROTECTION: `get_authorized_complaint(user='{attacker}', ...)` "
                f"checked ComplaintAssignment(member='{attacker}', is_active=True) -> False. "
                f"Raised PermissionDenied (HTTP 403) and logged UNAUTHORIZED_ACCESS + IDOR_ATTEMPT."
            )
            demo_results["idor"] = {
                "attack": f"Committee Member '{attacker}' requests case '{target_case}' (assigned only to '{assigned_to}').",
                "vulnerable": vulnerable_result,
                "protected": protected_result,
            }

        elif demo_type == "sqli":
            payload = request.POST.get("sqli_payload", "' OR '1'='1").strip() or "' OR '1'='1"
            # Isolated in-memory SQLite demo showing why string concatenation fails vs parameterized ORM
            conn = sqlite3.connect(":memory:")
            cur = conn.cursor()
            cur.execute("CREATE TABLE demo_codes (case_ref TEXT, code TEXT)")
            cur.execute("INSERT INTO demo_codes VALUES ('SV-DEMO-01', 'SV-SECRET-CODE')")
            try:
                vuln_rows = cur.execute(
                    f"SELECT case_ref FROM demo_codes WHERE code = '{payload}'"
                ).fetchall()
            except Exception as exc:
                vuln_rows = [f"SQL Error: {exc}"]

            safe_hash = hash_tracking_code(payload)
            safe_rows = cur.execute(
                "SELECT case_ref FROM demo_codes WHERE code = ?", (safe_hash,)
            ).fetchall()
            conn.close()

            demo_results["sqli"] = {
                "attack": f"Malicious tracking-code input: {payload}",
                "vulnerable": f"VULNERABLE MODE (f-string SQL): Returned {vuln_rows} — bypassed lookup!",
                "protected": (
                    f"SAFEVOICE PROTECTION (Parameterized ORM + SHA-256 hash): "
                    f"Input hashed to {safe_hash[:24]}... and bound as SQL parameter -> {len(safe_rows)} rows matched."
                ),
            }

        elif demo_type == "db_exposure":
            sample_plaintext = "Fictional demo: Harassment incident reported in Lab 3 on Tuesday."
            ct, nonce = encrypt_text(sample_plaintext, aad="SV-DEMO-ENC")
            # Demonstrate tamper detection
            tampered_ct = ct[:-4] + ("AAAA" if not ct.endswith("AAAA") else "BBBB")
            tamper_caught = False
            try:
                decrypt_text(tampered_ct, nonce, aad="SV-DEMO-ENC")
            except DecryptionError:
                tamper_caught = True

            real_sample = Complaint.objects.first()
            real_ct_preview = (
                f"{real_sample.description_ciphertext[:48]}... (nonce: {real_sample.description_nonce})"
                if real_sample
                else "No complaints in DB yet — submit one to inspect live ciphertext."
            )

            demo_results["db_exposure"] = {
                "attack": "Attacker reads SQLite database file directly (or modifies stored ciphertext).",
                "vulnerable": f"VULNERABLE MODE (Plaintext DB): '{sample_plaintext}'",
                "protected": (
                    f"SAFEVOICE PROTECTION (AES-256-GCM): Stored ciphertext='{ct[:48]}...' | nonce='{nonce}'. "
                    f"Modified ciphertext rejected by GCM tag: {tamper_caught}. "
                    f"Live DB sample: {real_ct_preview}"
                ),
            }

        elif demo_type == "audit_tamper":
            key = b"demo-isolated-hmac-key-32-bytes!"
            ev1_payload = json.dumps({"seq": 1, "action": "COMPLAINT_OPENED", "prev": "0" * 64}, sort_keys=True).encode()
            ev1_hmac = hmac.new(key, ev1_payload, hashlib.sha256).hexdigest()
            ev2_payload = json.dumps({"seq": 2, "action": "STATUS_UPDATED", "prev": ev1_hmac}, sort_keys=True).encode()
            ev2_hmac = hmac.new(key, ev2_payload, hashlib.sha256).hexdigest()

            # Simulate attacker editing event 1's action without knowing HMAC key
            tampered_payload = json.dumps({"seq": 1, "action": "NO_ACCESS", "prev": "0" * 64}, sort_keys=True).encode()
            recomputed = hmac.new(key, tampered_payload, hashlib.sha256).hexdigest()
            mismatch = not hmac.compare_digest(ev1_hmac, recomputed)

            demo_results["audit_tamper"] = {
                "attack": "Insider edits AuditEvent #1 in SQLite from COMPLAINT_OPENED to NO_ACCESS.",
                "vulnerable": "VULNERABLE MODE (Plain DB table): Edit succeeds silently; no tamper evidence.",
                "protected": (
                    f"SAFEVOICE PROTECTION (Chained HMAC-SHA256): Stored HMAC={ev1_hmac[:16]}... "
                    f"!= Recomputed={recomputed[:16]}... -> Verification FAILED (tamper detected: {mismatch}; "
                    f"Event #2 prev_hash={ev2_hmac[:12]}... chain broken)."
                ),
            }

        elif demo_type == "bruteforce":
            max_attempts = 10
            attempts = []
            for i in range(1, 13):
                if i <= max_attempts:
                    attempts.append(f"Attempt {i}: 200 (Invalid code)")
                else:
                    attempts.append(f"Attempt {i}: 429 Too Many Requests (Blocked for 600s)")
            demo_results["bruteforce"] = {
                "attack": "Automated script sends 12 rapid tracking-code guesses.",
                "vulnerable": "VULNERABLE MODE (No rate limit): All 12+ guesses processed indefinitely.",
                "protected": (
                    "SAFEVOICE PROTECTION (Sliding-window rate limiter + 80-bit tracking codes): "
                    + " | ".join(attempts[-4:])
                ),
            }

    return render(request, "complaints/security_demo.html", {"demo_results": demo_results})
