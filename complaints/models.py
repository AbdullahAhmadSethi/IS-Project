"""
Database models for SafeVoice.

Designed for compatibility with both SQLite (local development) and PostgreSQL (Neon).
Sensitive fields (complaint description, responses, TOTP secrets) are stored encrypted
at rest using AES-256-GCM; tracking codes are stored only as cryptographic hashes.
"""

import uuid

from django.contrib.auth.models import AbstractUser
from django.db import models
from django.utils import timezone


class CommitteeUser(AbstractUser):
    """Authenticated committee member or administrator."""

    class Role(models.TextChoices):
        MEMBER = "MEMBER", "Committee Member"
        ADMIN = "ADMIN", "Administrator"

    role = models.CharField(
        max_length=16,
        choices=Role.choices,
        default=Role.MEMBER,
        db_index=True,
    )
    display_alias = models.CharField(
        max_length=80,
        help_text="Safe alias shown to reporters in Watch the Watchers access history.",
    )
    is_mfa_enabled = models.BooleanField(default=False)

    def save(self, *args, **kwargs):
        if not self.display_alias:
            prefix = "Administrator" if self.role == self.Role.ADMIN else "Committee Member"
            self.display_alias = f"{prefix} ({self.username})"
        super().save(*args, **kwargs)

    @property
    def is_admin_role(self) -> bool:
        return self.role == self.Role.ADMIN

    def __str__(self) -> str:
        return f"{self.display_alias} [{self.get_role_display()}]"


class MFAConfig(models.Model):
    """TOTP Multi-Factor Authentication configuration for a committee user."""

    user = models.OneToOneField(
        CommitteeUser,
        on_delete=models.CASCADE,
        related_name="mfa_config",
    )
    secret_ciphertext = models.TextField()
    secret_nonce = models.CharField(max_length=64)
    recovery_code_hashes = models.JSONField(default=list)
    enrolled_at = models.DateTimeField(null=True, blank=True)
    last_verified_at = models.DateTimeField(null=True, blank=True)
    failed_attempts = models.PositiveIntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)

    def __str__(self) -> str:
        return f"MFA Config for {self.user.username}"


class Complaint(models.Model):
    """Anonymous student complaint with AES-256-GCM encrypted description."""

    class Category(models.TextChoices):
        HARASSMENT = "HARASSMENT", "Harassment"
        BULLYING = "BULLYING", "Bullying"
        MISCONDUCT = "MISCONDUCT", "Misconduct"
        OTHER = "OTHER", "Other"

    class Status(models.TextChoices):
        SUBMITTED = "SUBMITTED", "Submitted"
        UNDER_REVIEW = "UNDER_REVIEW", "Under Review"
        ACTION_TAKEN = "ACTION_TAKEN", "Action Taken"
        RESOLVED = "RESOLVED", "Resolved"
        CLOSED = "CLOSED", "Closed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    case_ref = models.CharField(max_length=20, unique=True, db_index=True)
    category = models.CharField(max_length=20, choices=Category.choices, db_index=True)
    title = models.CharField(max_length=200)
    description_ciphertext = models.TextField()
    description_nonce = models.CharField(max_length=64)
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.SUBMITTED,
        db_index=True,
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.case_ref} ({self.get_category_display()})"


class TrackingCredential(models.Model):
    """Stores only the SHA-256 hash of a reporter's high-entropy tracking code."""

    complaint = models.OneToOneField(
        Complaint,
        on_delete=models.CASCADE,
        related_name="tracking_credential",
    )
    code_hash = models.CharField(max_length=64, unique=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"Credential for {self.complaint.case_ref}"


class ComplaintAssignment(models.Model):
    """Maps which committee members are authorized to access a specific complaint."""

    complaint = models.ForeignKey(
        Complaint,
        on_delete=models.CASCADE,
        related_name="assignments",
    )
    committee_member = models.ForeignKey(
        CommitteeUser,
        on_delete=models.CASCADE,
        related_name="assigned_cases",
    )
    assigned_by = models.ForeignKey(
        CommitteeUser,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="assignments_made",
    )
    assigned_at = models.DateTimeField(auto_now_add=True)
    is_active = models.BooleanField(default=True, db_index=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["complaint", "committee_member"],
                name="unique_complaint_member_assignment",
            )
        ]

    def __str__(self) -> str:
        return f"{self.complaint.case_ref} -> {self.committee_member.username}"


class ComplaintResponse(models.Model):
    """Encrypted two-way anonymous communication between committee and reporter."""

    class SenderType(models.TextChoices):
        COMMITTEE = "COMMITTEE", "Committee"
        REPORTER = "REPORTER", "Anonymous Reporter"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    complaint = models.ForeignKey(
        Complaint,
        on_delete=models.CASCADE,
        related_name="responses",
    )
    sender_type = models.CharField(max_length=16, choices=SenderType.choices)
    author = models.ForeignKey(
        CommitteeUser,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="responses_sent",
    )
    author_alias = models.CharField(max_length=100)
    message_ciphertext = models.TextField()
    message_nonce = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["created_at"]

    def __str__(self) -> str:
        return f"{self.sender_type} response on {self.complaint.case_ref}"


class AuditEvent(models.Model):
    """
    Watch the Watchers: Chained HMAC-SHA256 tamper-evident audit log.
    Append-only; updates and deletions via normal ORM methods are blocked.
    """

    class Action(models.TextChoices):
        COMPLAINT_OPENED = "COMPLAINT_OPENED", "Complaint Opened"
        DETAILS_VIEWED = "DETAILS_VIEWED", "Sensitive Details Viewed"
        STATUS_UPDATED = "STATUS_UPDATED", "Status Updated"
        RESPONSE_ADDED = "RESPONSE_ADDED", "Response Added"
        CASE_ASSIGNED = "CASE_ASSIGNED", "Case Assigned"
        UNAUTHORIZED_ACCESS = "UNAUTHORIZED_ACCESS", "Unauthorized Access Attempt"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    sequence_number = models.BigIntegerField(unique=True, db_index=True)
    complaint = models.ForeignKey(
        Complaint,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="audit_events",
    )
    case_ref = models.CharField(max_length=20, db_index=True)
    actor = models.ForeignKey(
        CommitteeUser,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="audit_events",
    )
    actor_alias = models.CharField(max_length=100)
    actor_role = models.CharField(max_length=40)
    action = models.CharField(max_length=40, choices=Action.choices)
    success = models.BooleanField(default=True)
    details_summary = models.CharField(max_length=255, blank=True)
    timestamp = models.DateTimeField(default=timezone.now)
    prev_hash = models.CharField(max_length=64)
    event_hash = models.CharField(max_length=64, unique=True)

    class Meta:
        ordering = ["sequence_number"]

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise PermissionError("AuditEvent records are append-only and cannot be modified.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise PermissionError("AuditEvent records cannot be deleted.")

    def __str__(self) -> str:
        return f"#{self.sequence_number} {self.case_ref} {self.action} by {self.actor_alias}"


class AuditCheckpoint(models.Model):
    """Database singleton row used for atomic sequence locking on audit appends."""

    id = models.PositiveSmallIntegerField(primary_key=True, default=1)
    latest_sequence = models.BigIntegerField(default=0)
    latest_hash = models.CharField(max_length=64, default="0" * 64)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self) -> str:
        return f"Checkpoint seq={self.latest_sequence}"


class SecurityEvent(models.Model):
    """Security monitoring events for administrators (failed logins, IDOR, tampering, rate limits)."""

    class Severity(models.TextChoices):
        INFO = "INFO", "Info"
        WARNING = "WARNING", "Warning"
        CRITICAL = "CRITICAL", "Critical"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    event_type = models.CharField(max_length=60, db_index=True)
    severity = models.CharField(max_length=16, choices=Severity.choices, default=Severity.WARNING)
    actor_username = models.CharField(max_length=150, blank=True)
    description = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"[{self.severity}] {self.event_type}"


class RateLimitEntry(models.Model):
    """Persistent sliding-window rate limit counter compatible with SQLite and PostgreSQL."""

    key = models.CharField(max_length=128, unique=True, db_index=True)
    count = models.PositiveIntegerField(default=0)
    window_start = models.DateTimeField(default=timezone.now)
    locked_until = models.DateTimeField(null=True, blank=True)

    def __str__(self) -> str:
        return f"{self.key}: {self.count}"
