"""
Committee authentication, MFA enrollment/verification, dashboard, and case-detail views.
"""

from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render
from django.views.decorators.http import require_POST

from .audit import log_security_event
from .crypto import DecryptionError, decrypt_text, encrypt_text
from .forms import (
    CommitteeLoginForm,
    CommitteeResponseForm,
    MFAVerifyForm,
    StatusUpdateForm,
)
from .mfa import generate_mfa_enrollment, verify_mfa_token
from .models import AuditEvent, Complaint, ComplaintResponse, SecurityEvent
from .permissions import (
    committee_mfa_required,
    get_authorized_complaint,
    is_mfa_session_verified,
)
from .ratelimit import check_rate_limit, get_client_identifier, reset_rate_limit


def committee_login(request):
    """Step 1 of Committee/Admin login: password authentication with rate limiting."""
    if is_mfa_session_verified(request):
        return redirect("admin_dashboard" if request.user.is_admin_role else "committee_dashboard")

    if request.method == "POST":
        client_id = get_client_identifier(request)
        allowed, retry_after = check_rate_limit(
            scope="committee_login",
            identifier=client_id,
            max_attempts=5,
            window_seconds=600,
            lock_seconds=900,
        )
        if not allowed:
            log_security_event(
                event_type="LOGIN_LOCKED",
                severity=SecurityEvent.Severity.CRITICAL,
                actor_username=request.POST.get("username", "")[:150],
                description=f"Login rate limit exceeded (retry in {retry_after}s).",
            )
            return render(
                request,
                "complaints/committee_login.html",
                {
                    "form": CommitteeLoginForm(request.POST),
                    "error_message": f"Too many failed login attempts. Please wait {retry_after} seconds.",
                },
                status=429,
            )

        form = CommitteeLoginForm(request.POST)
        if form.is_valid():
            username = form.cleaned_data["username"].strip()
            password = form.cleaned_data["password"]
            user = authenticate(request, username=username, password=password)
            if user is not None and user.is_active:
                reset_rate_limit("committee_login", client_id)
                login(request, user)
                request.session.pop("mfa_verified_user_id", None)
                if not user.is_mfa_enabled:
                    return redirect("mfa_enroll")
                return redirect("mfa_verify")

            log_security_event(
                event_type="LOGIN_FAILED",
                severity=SecurityEvent.Severity.WARNING,
                actor_username=username,
                description=f"Failed login attempt for username '{username}'.",
            )
            return render(
                request,
                "complaints/committee_login.html",
                {"form": form, "error_message": "Invalid username or password."},
            )
    else:
        form = CommitteeLoginForm()

    return render(request, "complaints/committee_login.html", {"form": form})


@login_required
def mfa_enroll(request):
    """Mandatory TOTP QR-code enrollment for first-time committee/admin users."""
    if request.user.is_mfa_enabled:
        return redirect("mfa_verify")

    if request.method == "POST":
        form = MFAVerifyForm(request.POST)
        if form.is_valid():
            ok, err = verify_mfa_token(
                request.user, form.cleaned_data["code"], complete_enrollment=True
            )
            if ok:
                request.session["mfa_verified_user_id"] = str(request.user.pk)
                request.session.pop("pending_qr_b64", None)
                request.session.pop("pending_recovery_codes", None)
                messages.success(request, "Two-Factor Authentication enrolled successfully.")
                return redirect(
                    "admin_dashboard" if request.user.is_admin_role else "committee_dashboard"
                )
            return render(
                request,
                "complaints/mfa_enroll.html",
                {
                    "form": form,
                    "qr_b64": request.session.get("pending_qr_b64", ""),
                    "recovery_codes": request.session.get("pending_recovery_codes", []),
                    "error_message": err,
                },
            )
    else:
        _, qr_b64, recovery_codes = generate_mfa_enrollment(request.user)
        request.session["pending_qr_b64"] = qr_b64
        request.session["pending_recovery_codes"] = recovery_codes
        form = MFAVerifyForm()

    return render(
        request,
        "complaints/mfa_enroll.html",
        {
            "form": form,
            "qr_b64": request.session.get("pending_qr_b64", ""),
            "recovery_codes": request.session.get("pending_recovery_codes", []),
        },
    )


@login_required
def mfa_verify(request):
    """Step 2 of Committee/Admin login: 6-digit TOTP or recovery code verification."""
    if not request.user.is_mfa_enabled:
        return redirect("mfa_enroll")
    if is_mfa_session_verified(request):
        return redirect("admin_dashboard" if request.user.is_admin_role else "committee_dashboard")

    if request.method == "POST":
        form = MFAVerifyForm(request.POST)
        if form.is_valid():
            ok, err = verify_mfa_token(request.user, form.cleaned_data["code"])
            if ok:
                request.session["mfa_verified_user_id"] = str(request.user.pk)
                return redirect(
                    "admin_dashboard" if request.user.is_admin_role else "committee_dashboard"
                )
            return render(
                request,
                "complaints/mfa_verify.html",
                {"form": form, "error_message": err},
            )
    else:
        form = MFAVerifyForm()

    return render(request, "complaints/mfa_verify.html", {"form": form})


@require_POST
def committee_logout(request):
    request.session.flush()
    logout(request)
    return redirect("landing")


@committee_mfa_required
def committee_dashboard(request):
    """
    Committee member dashboard: displays ONLY complaints assigned to the logged-in member
    and their own recent audit history.
    """
    assigned_complaints = (
        Complaint.objects.filter(
            assignments__committee_member=request.user,
            assignments__is_active=True,
        )
        .distinct()
        .order_by("-created_at")
    )
    my_history = AuditEvent.objects.filter(actor=request.user).order_by("-timestamp")[:15]
    return render(
        request,
        "complaints/committee_dashboard.html",
        {
            "assigned_complaints": assigned_complaints,
            "my_history": my_history,
        },
    )


@committee_mfa_required
def complaint_detail(request, complaint_id):
    """
    Centralized complaint detail view.
    Authorization and Watch-the-Watchers audit logging are enforced before decryption.
    """
    if request.method == "POST":
        post_action = request.POST.get("post_action", "")
        if post_action == "update_status":
            status_form = StatusUpdateForm(request.POST)
            if status_form.is_valid():
                new_status = status_form.cleaned_data["status"]
                new_label = dict(Complaint.Status.choices).get(new_status, new_status)
                complaint = get_authorized_complaint(
                    request.user,
                    complaint_id,
                    action=AuditEvent.Action.STATUS_UPDATED,
                    details_summary=f"Status updated to {new_label}",
                )
                complaint.status = new_status
                complaint.save(update_fields=["status", "updated_at"])
                messages.success(request, f"Case status updated to {new_label}.")
                return redirect("complaint_detail", complaint_id=complaint.id)
        elif post_action == "add_response":
            resp_form = CommitteeResponseForm(request.POST)
            if resp_form.is_valid():
                complaint = get_authorized_complaint(
                    request.user,
                    complaint_id,
                    action=AuditEvent.Action.RESPONSE_ADDED,
                    details_summary="Committee response added",
                )
                ct, nonce = encrypt_text(resp_form.cleaned_data["message"], aad=complaint.case_ref)
                ComplaintResponse.objects.create(
                    complaint=complaint,
                    sender_type=ComplaintResponse.SenderType.COMMITTEE,
                    author=request.user,
                    author_alias=request.user.display_alias,
                    message_ciphertext=ct,
                    message_nonce=nonce,
                )
                messages.success(request, "Encrypted response sent to reporter.")
                return redirect("complaint_detail", complaint_id=complaint.id)

    complaint = get_authorized_complaint(
        request.user,
        complaint_id,
        action=AuditEvent.Action.COMPLAINT_OPENED,
        details_summary="Opened complaint details",
    )

    try:
        decrypted_description = decrypt_text(
            complaint.description_ciphertext,
            complaint.description_nonce,
            aad=complaint.case_ref,
        )
    except DecryptionError:
        log_security_event(
            event_type="DECRYPTION_ERROR",
            severity=SecurityEvent.Severity.CRITICAL,
            actor_username=request.user.username,
            description=f"Decryption failed for complaint {complaint.case_ref}.",
        )
        decrypted_description = "[Decryption error: ciphertext integrity verification failed.]"

    decrypted_responses = []
    for resp in complaint.responses.order_by("created_at"):
        try:
            body = decrypt_text(resp.message_ciphertext, resp.message_nonce, aad=complaint.case_ref)
        except DecryptionError:
            body = "[Decryption error: message integrity verification failed.]"
        decrypted_responses.append(
            {
                "sender_type": resp.sender_type,
                "author_alias": resp.author_alias,
                "message": body,
                "created_at": resp.created_at,
            }
        )

    case_audit_events = AuditEvent.objects.filter(complaint=complaint).order_by("sequence_number")

    return render(
        request,
        "complaints/complaint_detail.html",
        {
            "complaint": complaint,
            "decrypted_description": decrypted_description,
            "decrypted_responses": decrypted_responses,
            "status_form": StatusUpdateForm(initial={"status": complaint.status}),
            "response_form": CommitteeResponseForm(),
            "case_audit_events": case_audit_events,
        },
    )
