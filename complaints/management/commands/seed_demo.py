"""
Management command to seed fictional demo accounts and sample complaints for SafeVoice viva.
All data is strictly fictional.
"""

from django.core.management.base import BaseCommand
from django.db import transaction

from complaints.audit import record_audit_event
from complaints.crypto import encrypt_text, generate_case_ref, generate_tracking_code, hash_tracking_code
from complaints.models import (
    AuditEvent,
    CommitteeUser,
    Complaint,
    ComplaintAssignment,
    ComplaintResponse,
    TrackingCredential,
)


class Command(BaseCommand):
    help = "Seed fictional demo accounts and sample encrypted complaints for SafeVoice."

    def handle(self, *args, **options):
        with transaction.atomic():
            admin_user, created_admin = CommitteeUser.objects.get_or_create(
                username="admin_demo",
                defaults={
                    "display_alias": "Administrator 1",
                    "role": CommitteeUser.Role.ADMIN,
                    "is_staff": True,
                },
            )
            if created_admin:
                admin_user.set_password("SafeVoiceAdmin#2026")
                admin_user.save()

            member_a, created_a = CommitteeUser.objects.get_or_create(
                username="committee_a",
                defaults={
                    "display_alias": "Committee Member A",
                    "role": CommitteeUser.Role.MEMBER,
                },
            )
            if created_a:
                member_a.set_password("SafeVoiceMemberA#2026")
                member_a.save()

            member_b, created_b = CommitteeUser.objects.get_or_create(
                username="committee_b",
                defaults={
                    "display_alias": "Committee Member B",
                    "role": CommitteeUser.Role.MEMBER,
                },
            )
            if created_b:
                member_b.set_password("SafeVoiceMemberB#2026")
                member_b.save()

            if not Complaint.objects.exists():
                case_ref = generate_case_ref()
                demo_code = generate_tracking_code()
                ct, nonce = encrypt_text(
                    "Fictional demo report: Repeated verbal harassment after lab sessions in Block C.",
                    aad=case_ref,
                )
                c1 = Complaint.objects.create(
                    case_ref=case_ref,
                    category=Complaint.Category.HARASSMENT,
                    title="Lab Harassment Incident (Demo)",
                    description_ciphertext=ct,
                    description_nonce=nonce,
                    status=Complaint.Status.UNDER_REVIEW,
                )
                TrackingCredential.objects.create(
                    complaint=c1,
                    code_hash=hash_tracking_code(demo_code),
                )
                ComplaintAssignment.objects.create(
                    complaint=c1,
                    committee_member=member_a,
                    assigned_by=admin_user,
                    is_active=True,
                )
                record_audit_event(
                    complaint=c1,
                    case_ref=c1.case_ref,
                    actor=admin_user,
                    action=AuditEvent.Action.CASE_ASSIGNED,
                    success=True,
                    details_summary="Assigned case to Committee Member A",
                )
                record_audit_event(
                    complaint=c1,
                    case_ref=c1.case_ref,
                    actor=member_a,
                    action=AuditEvent.Action.COMPLAINT_OPENED,
                    success=True,
                    details_summary="Opened complaint details",
                )
                r_ct, r_nonce = encrypt_text(
                    "Thank you for reporting this. The committee has scheduled a confidential review.",
                    aad=c1.case_ref,
                )
                ComplaintResponse.objects.create(
                    complaint=c1,
                    sender_type=ComplaintResponse.SenderType.COMMITTEE,
                    author=member_a,
                    author_alias=member_a.display_alias,
                    message_ciphertext=r_ct,
                    message_nonce=r_nonce,
                )
                record_audit_event(
                    complaint=c1,
                    case_ref=c1.case_ref,
                    actor=member_a,
                    action=AuditEvent.Action.RESPONSE_ADDED,
                    success=True,
                    details_summary="Committee response added",
                )
                self.stdout.write(self.style.SUCCESS(f"Demo complaint {case_ref} tracking code: {demo_code}"))

        self.stdout.write(self.style.SUCCESS("Demo accounts ready: admin_demo, committee_a, committee_b"))
