import tempfile
from pathlib import Path

import pyotp
from django.core.exceptions import PermissionDenied
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from complaints.audit import record_audit_event, verify_audit_chain
from complaints.crypto import (
    DecryptionError,
    decrypt_text,
    encrypt_text,
    generate_tracking_code,
    hash_tracking_code,
)
from complaints.mfa import generate_mfa_enrollment, verify_mfa_token
from complaints.models import (
    AuditCheckpoint,
    AuditEvent,
    CommitteeUser,
    Complaint,
    ComplaintAssignment,
    ComplaintResponse,
    RateLimitEntry,
    SecurityEvent,
    TrackingCredential,
)


class SafeVoiceTestBase(TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.checkpoint_path = Path(self._tmpdir.name) / "audit_checkpoint.json"
        self._override = override_settings(SAFEVOICE_CHECKPOINT_FILE=self.checkpoint_path)
        self._override.enable()

        self.admin = CommitteeUser.objects.create_user(
            username="admin1",
            password="StrongAdminPassword!1",
            display_alias="Administrator 1",
            role=CommitteeUser.Role.ADMIN,
        )
        self.member_a = CommitteeUser.objects.create_user(
            username="member_a",
            password="StrongMemberPasswordA!1",
            display_alias="Committee Member A",
            role=CommitteeUser.Role.MEMBER,
        )
        self.member_b = CommitteeUser.objects.create_user(
            username="member_b",
            password="StrongMemberPasswordB!1",
            display_alias="Committee Member B",
            role=CommitteeUser.Role.MEMBER,
        )

    def tearDown(self):
        self._override.disable()
        self._tmpdir.cleanup()

    def _enroll_and_login(self, client: Client, user: CommitteeUser, password: str):
        uri, _, _ = generate_mfa_enrollment(user)
        secret = pyotp.parse_uri(uri).secret
        totp = pyotp.TOTP(secret)
        verify_mfa_token(user, totp.now(), complete_enrollment=True)

        client.login(username=user.username, password=password)
        session = client.session
        session["mfa_verified_user_id"] = str(user.pk)
        session.save()
        return totp


class AnonymousReportingTests(SafeVoiceTestBase):
    def test_successful_submission_stores_hash_and_ciphertext(self):
        client = Client()
        resp = client.post(
            reverse("submit_complaint"),
            {
                "category": Complaint.Category.HARASSMENT,
                "title": "Harassment in Physics Lab",
                "description": "A teaching assistant made repeated intimidating remarks during lab.",
            },
        )
        self.assertEqual(resp.status_code, 302)
        self.assertRedirects(resp, reverse("submission_confirmation"), fetch_redirect_response=False)

        complaint = Complaint.objects.get()
        self.assertNotIn("intimidating remarks", complaint.description_ciphertext)
        decrypted = decrypt_text(
            complaint.description_ciphertext, complaint.description_nonce, aad=complaint.case_ref
        )
        self.assertIn("intimidating remarks", decrypted)

        cred = TrackingCredential.objects.get(complaint=complaint)
        self.assertEqual(len(cred.code_hash), 64)

        # Confirmation shows tracking code once, then clears it
        conf1 = client.get(reverse("submission_confirmation"))
        self.assertEqual(conf1.status_code, 200)
        conf2 = client.get(reverse("submission_confirmation"))
        self.assertEqual(conf2.status_code, 302)

    def test_invalid_submission_rejected(self):
        client = Client()
        resp = client.post(
            reverse("submit_complaint"),
            {"category": "INVALID", "title": "Hi", "description": "Short"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(Complaint.objects.count(), 0)

    def test_tracking_code_generation_unique_and_incorrect_code_rejected(self):
        code1 = generate_tracking_code()
        code2 = generate_tracking_code()
        self.assertNotEqual(code1, code2)
        self.assertTrue(code1.startswith("SV-"))

        ct, nonce = encrypt_text("Confidential incident text", aad="SV-TEST01")
        c = Complaint.objects.create(
            case_ref="SV-TEST01",
            category=Complaint.Category.BULLYING,
            title="Bullying report",
            description_ciphertext=ct,
            description_nonce=nonce,
        )
        TrackingCredential.objects.create(complaint=c, code_hash=hash_tracking_code(code1))

        client = Client()
        resp = client.post(
            reverse("track_complaint"),
            {"action": "lookup", "tracking_code": code2},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "No complaint matched that tracking code")
        self.assertNotContains(resp, "Confidential incident text")


class EncryptionTests(SafeVoiceTestBase):
    def test_encrypt_decrypt_unique_nonces(self):
        ct1, n1 = encrypt_text("Sensitive text", aad="SV-1")
        ct2, n2 = encrypt_text("Sensitive text", aad="SV-1")
        self.assertNotEqual(n1, n2)
        self.assertNotEqual(ct1, ct2)
        self.assertEqual(decrypt_text(ct1, n1, aad="SV-1"), "Sensitive text")

    def test_modified_ciphertext_and_wrong_key_rejected(self):
        ct, nonce = encrypt_text("Secret report", aad="SV-1")
        tampered = ("A" if ct[0] != "A" else "B") + ct[1:]
        with self.assertRaises(DecryptionError):
            decrypt_text(tampered, nonce, aad="SV-1")

        wrong_key = b"X" * 32
        with self.assertRaises(DecryptionError):
            decrypt_text(ct, nonce, aad="SV-1", key=wrong_key)


class AccessControlAndIDORTests(SafeVoiceTestBase):
    def setUp(self):
        super().setUp()
        ct, nonce = encrypt_text("Assigned only to Member A", aad="SV-CASEA1")
        self.complaint = Complaint.objects.create(
            case_ref="SV-CASEA1",
            category=Complaint.Category.MISCONDUCT,
            title="Misconduct Case",
            description_ciphertext=ct,
            description_nonce=nonce,
        )
        ComplaintAssignment.objects.create(
            complaint=self.complaint, committee_member=self.member_a, assigned_by=self.admin
        )

    def test_unauthenticated_committee_access_redirected(self):
        client = Client()
        resp = client.get(reverse("committee_dashboard"))
        self.assertEqual(resp.status_code, 302)
        self.assertIn(reverse("committee_login"), resp.url)

    def test_assigned_member_can_access_case(self):
        client = Client()
        self._enroll_and_login(client, self.member_a, "StrongMemberPasswordA!1")
        resp = client.get(reverse("complaint_detail", args=[self.complaint.id]))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Assigned only to Member A")

    def test_unassigned_member_idor_blocked_and_logged(self):
        client = Client()
        self._enroll_and_login(client, self.member_b, "StrongMemberPasswordB!1")
        resp = client.get(reverse("complaint_detail", args=[self.complaint.id]))
        self.assertEqual(resp.status_code, 403)
        self.assertNotContains(resp, "Assigned only to Member A", status_code=403)

        # Unauthorized status update also blocked
        resp_post = client.post(
            reverse("complaint_detail", args=[self.complaint.id]),
            {"post_action": "update_status", "status": Complaint.Status.CLOSED},
        )
        self.assertEqual(resp_post.status_code, 403)
        self.assertTrue(
            AuditEvent.objects.filter(
                complaint=self.complaint,
                action=AuditEvent.Action.UNAUTHORIZED_ACCESS,
                success=False,
            ).exists()
        )
        self.assertTrue(SecurityEvent.objects.filter(event_type="IDOR_ATTEMPT").exists())


class WatchTheWatchersTests(SafeVoiceTestBase):
    def setUp(self):
        super().setUp()
        ct, nonce = encrypt_text("Watch the Watchers test case", aad="SV-WTW01")
        self.complaint = Complaint.objects.create(
            case_ref="SV-WTW01",
            category=Complaint.Category.HARASSMENT,
            title="WTW Test",
            description_ciphertext=ct,
            description_nonce=nonce,
        )
        self.code = generate_tracking_code()
        TrackingCredential.objects.create(
            complaint=self.complaint, code_hash=hash_tracking_code(self.code)
        )
        ComplaintAssignment.objects.create(
            complaint=self.complaint, committee_member=self.member_a, assigned_by=self.admin
        )

    def test_actions_create_events_and_reporter_viewing_does_not(self):
        c_client = Client()
        self._enroll_and_login(c_client, self.member_a, "StrongMemberPasswordA!1")

        # Open, update status, add response
        c_client.get(reverse("complaint_detail", args=[self.complaint.id]))
        c_client.post(
            reverse("complaint_detail", args=[self.complaint.id]),
            {"post_action": "update_status", "status": Complaint.Status.UNDER_REVIEW},
        )
        c_client.post(
            reverse("complaint_detail", args=[self.complaint.id]),
            {"post_action": "add_response", "message": "We are reviewing your case."},
        )
        count_before = AuditEvent.objects.filter(complaint=self.complaint).count()
        self.assertGreaterEqual(count_before, 3)

        # Reporter views tracking & access history + clicks verify
        r_client = Client()
        r_client.post(reverse("track_complaint"), {"action": "lookup", "tracking_code": self.code})
        r_resp = r_client.post(reverse("track_complaint"), {"action": "verify_history"})
        self.assertEqual(r_resp.status_code, 200)
        self.assertContains(r_resp, "VERIFIED:")
        self.assertContains(r_resp, "Committee Member A")
        self.assertNotContains(r_resp, "SAFEVOICE_AUDIT_HMAC_KEY")

        # Viewing access history must NOT generate recursive events
        count_after = AuditEvent.objects.filter(complaint=self.complaint).count()
        self.assertEqual(count_before, count_after)

    def test_tampering_mid_deletion_tail_deletion_and_bad_checkpoint_detected(self):
        ev1 = record_audit_event(
            complaint=self.complaint,
            case_ref=self.complaint.case_ref,
            actor=self.member_a,
            action=AuditEvent.Action.COMPLAINT_OPENED,
        )
        ev2 = record_audit_event(
            complaint=self.complaint,
            case_ref=self.complaint.case_ref,
            actor=self.member_a,
            action=AuditEvent.Action.STATUS_UPDATED,
        )
        ev3 = record_audit_event(
            complaint=self.complaint,
            case_ref=self.complaint.case_ref,
            actor=self.member_a,
            action=AuditEvent.Action.RESPONSE_ADDED,
        )
        self.assertEqual(verify_audit_chain()["status"], "VERIFIED")

        # 1. Editing an event breaks verification
        AuditEvent.objects.filter(pk=ev1.pk).update(actor_alias="Tampered Actor")
        res_edit = verify_audit_chain()
        self.assertEqual(res_edit["status"], "FAILED")

        # Restore ev1
        AuditEvent.objects.filter(pk=ev1.pk).update(actor_alias=self.member_a.display_alias)
        self.assertEqual(verify_audit_chain()["status"], "VERIFIED")

        # 2. Deleting a middle event breaks verification
        AuditEvent.objects.filter(pk=ev2.pk).delete()
        res_mid = verify_audit_chain()
        self.assertEqual(res_mid["status"], "FAILED")

    def test_tail_deletion_and_invalid_checkpoint_detected(self):
        record_audit_event(
            complaint=self.complaint,
            case_ref=self.complaint.case_ref,
            actor=self.member_a,
            action=AuditEvent.Action.COMPLAINT_OPENED,
        )
        ev2 = record_audit_event(
            complaint=self.complaint,
            case_ref=self.complaint.case_ref,
            actor=self.member_a,
            action=AuditEvent.Action.STATUS_UPDATED,
        )
        # Simulate attacker deleting the latest event AND rolling back DB AuditCheckpoint
        AuditEvent.objects.filter(pk=ev2.pk).delete()
        AuditCheckpoint.objects.filter(id=1).update(latest_sequence=1)
        res_tail = verify_audit_chain()
        self.assertEqual(res_tail["status"], "FAILED")

        # Corrupt external checkpoint file
        self.checkpoint_path.write_text('{"latest_sequence": 1, "latest_hash": "bad", "checkpoint_hmac": "bad"}')
        res_cp = verify_audit_chain()
        self.assertEqual(res_cp["status"], "FAILED")


class MFATests(SafeVoiceTestBase):
    def test_mfa_flow_and_lockout(self):
        uri, _, _ = generate_mfa_enrollment(self.member_a)
        secret = pyotp.parse_uri(uri).secret
        totp = pyotp.TOTP(secret)

        # Missing MFA blocks dashboard
        client = Client()
        client.login(username="member_a", password="StrongMemberPasswordA!1")
        resp = client.get(reverse("committee_dashboard"))
        self.assertEqual(resp.status_code, 302)

        # Wrong code fails
        ok, _ = verify_mfa_token(self.member_a, "000000", complete_enrollment=True)
        self.assertFalse(ok)

        # Correct code succeeds
        ok, _ = verify_mfa_token(self.member_a, totp.now(), complete_enrollment=True)
        self.assertTrue(ok)

        # 5 consecutive failures trigger lockout
        for _ in range(5):
            ok, msg = verify_mfa_token(self.member_a, "123456")
            self.assertFalse(ok)
        self.assertIn("Locked", msg)


class InputSecurityAndAvailabilityTests(SafeVoiceTestBase):
    def test_sqli_and_xss_payloads_safely_handled(self):
        client = Client()
        resp = client.post(
            reverse("submit_complaint"),
            {
                "category": Complaint.Category.OTHER,
                "title": "<script>alert('xss')</script> Report",
                "description": "Details with ' OR '1'='1; DROP TABLE complaints_complaint;-- payload.",
            },
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(Complaint.objects.count(), 1)

        # Verify XSS is escaped in HTML when tracked
        code = client.session.get("once_tracking_code")
        client.post(reverse("track_complaint"), {"action": "lookup", "tracking_code": code})
        track_resp = client.get(reverse("track_complaint"))
        self.assertNotContains(track_resp, "<script>alert('xss')</script>")
        self.assertContains(track_resp, "&lt;script&gt;")

    def test_rate_limiting_tracking_login_and_submission(self):
        RateLimitEntry.objects.all().delete()
        client = Client()

        # Tracking rate limit (10 allowed, 11th returns 429)
        for _ in range(10):
            r = client.post(
                reverse("track_complaint"),
                {"action": "lookup", "tracking_code": "SV-INVALID-0000"},
            )
            self.assertEqual(r.status_code, 200)
        r_blocked = client.post(
            reverse("track_complaint"),
            {"action": "lookup", "tracking_code": "SV-INVALID-0000"},
        )
        self.assertEqual(r_blocked.status_code, 429)

        # Login rate limit (5 allowed, 6th returns 429)
        for _ in range(5):
            r = client.post(
                reverse("committee_login"),
                {"username": "member_a", "password": "WrongPassword123"},
            )
            self.assertEqual(r.status_code, 200)
        r_login_blocked = client.post(
            reverse("committee_login"),
            {"username": "member_a", "password": "WrongPassword123"},
        )
        self.assertEqual(r_login_blocked.status_code, 429)

        # Submission rate limit (5 allowed, 6th returns 429)
        for i in range(5):
            r = client.post(
                reverse("submit_complaint"),
                {
                    "category": Complaint.Category.OTHER,
                    "title": f"Valid Title {i}",
                    "description": "This is a sufficiently long description for testing rate limit.",
                },
            )
            self.assertEqual(r.status_code, 302)
        r_sub_blocked = client.post(
            reverse("submit_complaint"),
            {
                "category": Complaint.Category.OTHER,
                "title": "Blocked Title",
                "description": "This is a sufficiently long description for testing rate limit.",
            },
        )
        self.assertEqual(r_sub_blocked.status_code, 429)
