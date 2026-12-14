"""
Administrator Dashboard, user/role management, case assignment, and audit verification views.
"""

from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from .audit import log_security_event, record_audit_event, verify_audit_chain
from .forms import AssignComplaintForm, CreateCommitteeUserForm
from .models import (
    AuditEvent,
    CommitteeUser,
    Complaint,
    ComplaintAssignment,
    SecurityEvent,
)
from .permissions import admin_mfa_required


@admin_mfa_required
def admin_dashboard(request):
    """Administrator overview: complaints metadata, assignments, users, security events."""
    complaints = Complaint.objects.prefetch_related("assignments__committee_member").order_by(
        "-created_at"
    )
    users = CommitteeUser.objects.order_by("role", "username")
    security_events = SecurityEvent.objects.order_by("-created_at")[:25]
    create_user_form = CreateCommitteeUserForm()
    assign_form = AssignComplaintForm()

    return render(
        request,
        "complaints/admin_dashboard.html",
        {
            "complaints": complaints,
            "users": users,
            "security_events": security_events,
            "create_user_form": create_user_form,
            "assign_form": assign_form,
            "total_complaints": complaints.count(),
            "total_audit_events": AuditEvent.objects.count(),
            "total_security_events": SecurityEvent.objects.count(),
        },
    )


@admin_mfa_required
@require_POST
def admin_create_user(request):
    """Create a new Committee Member or Administrator account."""
    form = CreateCommitteeUserForm(request.POST)
    if form.is_valid():
        user = CommitteeUser.objects.create_user(
            username=form.cleaned_data["username"],
            password=form.cleaned_data["password"],
            display_alias=form.cleaned_data["display_alias"].strip(),
            role=form.cleaned_data["role"],
            is_mfa_enabled=False,
        )
        log_security_event(
            event_type="USER_CREATED",
            severity=SecurityEvent.Severity.INFO,
            actor_username=request.user.username,
            description=f"Admin {request.user.username} created {user.get_role_display()} account '{user.username}'.",
        )
        messages.success(
            request,
            f"Account '{user.username}' created. They will be prompted to enroll MFA on first login.",
        )
    else:
        for field, errs in form.errors.items():
            for err in errs:
                messages.error(request, f"{field}: {err}")
    return redirect("admin_dashboard")


@admin_mfa_required
@require_POST
def admin_toggle_role(request, user_id):
    """Switch a user's role between Committee Member and Administrator."""
    target = get_object_or_404(CommitteeUser, pk=user_id)
    if target.pk == request.user.pk:
        messages.error(request, "You cannot change your own role.")
        return redirect("admin_dashboard")

    new_role = (
        CommitteeUser.Role.ADMIN
        if target.role == CommitteeUser.Role.MEMBER
        else CommitteeUser.Role.MEMBER
    )
    target.role = new_role
    target.save(update_fields=["role"])
    log_security_event(
        event_type="ROLE_CHANGED",
        severity=SecurityEvent.Severity.INFO,
        actor_username=request.user.username,
        description=f"Admin {request.user.username} changed role of '{target.username}' to {target.get_role_display()}.",
    )
    messages.success(request, f"Updated {target.username} role to {target.get_role_display()}.")
    return redirect("admin_dashboard")


@admin_mfa_required
@require_POST
def admin_toggle_active(request, user_id):
    """Enable or disable a committee account."""
    target = get_object_or_404(CommitteeUser, pk=user_id)
    if target.pk == request.user.pk:
        messages.error(request, "You cannot deactivate your own account.")
        return redirect("admin_dashboard")

    target.is_active = not target.is_active
    target.save(update_fields=["is_active"])
    state = "activated" if target.is_active else "deactivated"
    log_security_event(
        event_type="ACCOUNT_STATUS_CHANGED",
        severity=SecurityEvent.Severity.WARNING,
        actor_username=request.user.username,
        description=f"Admin {request.user.username} {state} account '{target.username}'.",
    )
    messages.success(request, f"Account '{target.username}' {state}.")
    return redirect("admin_dashboard")


@admin_mfa_required
@require_POST
def admin_assign_complaint(request):
    """Assign a complaint to a committee member and record an AuditEvent."""
    form = AssignComplaintForm(request.POST)
    if form.is_valid():
        complaint = get_object_or_404(Complaint, pk=form.cleaned_data["complaint_id"])
        member = form.cleaned_data["committee_member"]
        assignment, created = ComplaintAssignment.objects.update_or_create(
            complaint=complaint,
            committee_member=member,
            defaults={"assigned_by": request.user, "is_active": True},
        )
        record_audit_event(
            complaint=complaint,
            case_ref=complaint.case_ref,
            actor=request.user,
            action=AuditEvent.Action.CASE_ASSIGNED,
            success=True,
            details_summary=f"Assigned case to {member.display_alias}",
        )
        messages.success(
            request, f"Assigned {complaint.case_ref} to {member.display_alias}."
        )
    else:
        messages.error(request, "Invalid assignment request.")
    return redirect("admin_dashboard")


@admin_mfa_required
def admin_audit_verify(request):
    """Dedicated Audit Integrity Verification page for administrators."""
    verification_result = None
    if request.method == "POST":
        verification_result = verify_audit_chain()
        if verification_result["status"] != "VERIFIED":
            log_security_event(
                event_type="TAMPER_DETECTED",
                severity=SecurityEvent.Severity.CRITICAL,
                actor_username=request.user.username,
                description=verification_result["message"],
            )

    recent_events = AuditEvent.objects.order_by("-sequence_number")[:50]
    return render(
        request,
        "complaints/audit_verify.html",
        {
            "verification_result": verification_result,
            "recent_events": recent_events,
            "total_events": AuditEvent.objects.count(),
        },
    )
