"""
Centralized Access Control & Watch-the-Watchers Enforcement for SafeVoice.

Implements:
- Deny-by-default authentication + MFA session verification
- Role-Based Access Control (Committee Member vs Administrator)
- Case-level (object-level) authorization against IDOR
- Centralized complaint access that guarantees an AuditEvent is recorded
"""

from functools import wraps

from django.core.exceptions import PermissionDenied
from django.http import Http404
from django.shortcuts import redirect

from .audit import log_security_event, record_audit_event
from .models import AuditEvent, CommitteeUser, Complaint, ComplaintAssignment, SecurityEvent


def is_mfa_session_verified(request) -> bool:
    if not request.user.is_authenticated:
        return False
    return request.session.get("mfa_verified_user_id") == str(request.user.pk)


def committee_mfa_required(view_func):
    """Require authenticated committee/admin user AND completed MFA in current session."""

    @wraps(view_func)
    def _wrapped(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return redirect("committee_login")
        if not is_mfa_session_verified(request):
            if not request.user.is_mfa_enabled:
                return redirect("mfa_enroll")
            return redirect("mfa_verify")
        return view_func(request, *args, **kwargs)

    return _wrapped


def admin_mfa_required(view_func):
    """Require authenticated Administrator with completed MFA."""

    @committee_mfa_required
    @wraps(view_func)
    def _wrapped(request, *args, **kwargs):
        if not request.user.is_admin_role:
            log_security_event(
                event_type="UNAUTHORIZED_ADMIN_ACCESS",
                severity=SecurityEvent.Severity.CRITICAL,
                actor_username=request.user.username,
                description=f"Non-admin user {request.user.username} attempted to access admin route {request.path}.",
            )
            raise PermissionDenied("Administrator privileges required.")
        return view_func(request, *args, **kwargs)

    return _wrapped


def get_authorized_complaint(
    user: CommitteeUser,
    complaint_id,
    *,
    action: str = AuditEvent.Action.COMPLAINT_OPENED,
    details_summary: str = "",
) -> Complaint:
    """
    Centralized complaint-access gatekeeper.
    Verifies case-level assignment (or Admin role), records an AuditEvent for both
    authorized and unauthorized attempts, and returns the Complaint only if authorized.
    """
    try:
        complaint = Complaint.objects.get(pk=complaint_id)
    except (Complaint.DoesNotExist, ValueError) as exc:
        raise Http404("Complaint not found.") from exc

    is_authorized = user.is_admin_role or ComplaintAssignment.objects.filter(
        complaint=complaint,
        committee_member=user,
        is_active=True,
    ).exists()

    if not is_authorized:
        record_audit_event(
            complaint=complaint,
            case_ref=complaint.case_ref,
            actor=user,
            action=AuditEvent.Action.UNAUTHORIZED_ACCESS,
            success=False,
            details_summary="Blocked unauthorized access attempt to unassigned case.",
        )
        log_security_event(
            event_type="IDOR_ATTEMPT",
            severity=SecurityEvent.Severity.CRITICAL,
            actor_username=user.username,
            description=f"User {user.username} attempted unauthorized access to case {complaint.case_ref}.",
        )
        raise PermissionDenied("You are not assigned to this complaint.")

    record_audit_event(
        complaint=complaint,
        case_ref=complaint.case_ref,
        actor=user,
        action=action,
        success=True,
        details_summary=details_summary,
    )
    return complaint
