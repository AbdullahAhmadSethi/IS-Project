"""
Public and Anonymous Reporter Portal views for SafeVoice.
"""

from django.contrib import messages
from django.db import connection, transaction
from django.http import JsonResponse
from django.shortcuts import redirect, render

from .audit import log_security_event, verify_audit_chain
from .crypto import (
    DecryptionError,
    decrypt_text,
    encrypt_text,
    generate_case_ref,
    generate_tracking_code,
    hash_tracking_code,
)
from .forms import AnonymousReplyForm, ComplaintSubmissionForm, TrackingLookupForm
from .models import AuditEvent, Complaint, ComplaintResponse, SecurityEvent, TrackingCredential
from .ratelimit import check_rate_limit, get_client_identifier


def health_check(request):
    """Lightweight health check endpoint for Render."""
    try:
        connection.ensure_connection()
        return JsonResponse({"status": "ok", "database": "connected"})
    except Exception:
        return JsonResponse({"status": "error"}, status=500)


def landing(request):
    """SafeVoice landing page."""
    return render(request, "complaints/landing.html")


def submit_complaint(request):
    """Anonymous complaint submission without any identity fields."""
    if request.method == "POST":
        client_id = get_client_identifier(request)
        allowed, retry_after = check_rate_limit(
            scope="submit_complaint",
            identifier=client_id,
            max_attempts=5,
            window_seconds=600,
        )
        if not allowed:
            log_security_event(
                event_type="RATE_LIMIT_HIT",
                severity=SecurityEvent.Severity.WARNING,
                description=f"Submission rate limit exceeded (retry in {retry_after}s).",
            )
            return render(
                request,
                "complaints/submit.html",
                {
                    "form": ComplaintSubmissionForm(request.POST),
                    "rate_limit_error": f"Too many submissions. Please wait {retry_after} seconds before trying again.",
                },
                status=429,
            )

        form = ComplaintSubmissionForm(request.POST)
        if form.is_valid():
            case_ref = generate_case_ref()
            while Complaint.objects.filter(case_ref=case_ref).exists():
                case_ref = generate_case_ref()

            tracking_code = generate_tracking_code()
            code_hash = hash_tracking_code(tracking_code)

            ct, nonce = encrypt_text(form.cleaned_data["description"], aad=case_ref)

            with transaction.atomic():
                complaint = Complaint.objects.create(
                    case_ref=case_ref,
                    category=form.cleaned_data["category"],
                    title=form.cleaned_data["title"],
                    description_ciphertext=ct,
                    description_nonce=nonce,
                )
                TrackingCredential.objects.create(
                    complaint=complaint,
                    code_hash=code_hash,
                )

            request.session["once_tracking_code"] = tracking_code
            request.session["once_case_ref"] = case_ref
            return redirect("submission_confirmation")
    else:
        form = ComplaintSubmissionForm()

    return render(request, "complaints/submit.html", {"form": form})


def submission_confirmation(request):
    """Display the generated tracking code exactly once after submission."""
    tracking_code = request.session.pop("once_tracking_code", None)
    case_ref = request.session.pop("once_case_ref", None)
    if not tracking_code or not case_ref:
        return redirect("track_complaint")
    return render(
        request,
        "complaints/submission_confirmation.html",
        {"tracking_code": tracking_code, "case_ref": case_ref},
    )


def track_complaint(request):
    """
    Anonymous complaint tracking, two-way reply, and Watch the Watchers access history.
    Viewing this page NEVER creates a new AuditEvent.
    """
    lookup_form = TrackingLookupForm()
    reply_form = AnonymousReplyForm()
    complaint = None
    decrypted_description = None
    decrypted_responses = []
    access_history = []
    verification_result = None
    error_message = None
    rate_limit_error = None

    active_code_hash = request.session.get("tracked_code_hash")

    if request.method == "POST":
        action = request.POST.get("action", "lookup")

        if action == "lookup":
            client_id = get_client_identifier(request)
            allowed, retry_after = check_rate_limit(
                scope="track_lookup",
                identifier=client_id,
                max_attempts=10,
                window_seconds=300,
                lock_seconds=600,
            )
            if not allowed:
                log_security_event(
                    event_type="RATE_LIMIT_HIT",
                    severity=SecurityEvent.Severity.WARNING,
                    description=f"Tracking-code lookup rate limit exceeded (retry in {retry_after}s).",
                )
                rate_limit_error = (
                    f"Too many tracking-code lookup attempts. Please wait {retry_after} seconds."
                )
                return render(
                    request,
                    "complaints/track.html",
                    {
                        "lookup_form": TrackingLookupForm(request.POST),
                        "rate_limit_error": rate_limit_error,
                    },
                    status=429,
                )

            lookup_form = TrackingLookupForm(request.POST)
            if lookup_form.is_valid():
                candidate_hash = hash_tracking_code(lookup_form.cleaned_data["tracking_code"])
                cred = TrackingCredential.objects.select_related("complaint").filter(
                    code_hash=candidate_hash
                ).first()
                if cred is None:
                    error_message = "No complaint matched that tracking code. Please check the code and try again."
                    request.session.pop("tracked_code_hash", None)
                    active_code_hash = None
                else:
                    request.session["tracked_code_hash"] = candidate_hash
                    active_code_hash = candidate_hash
            else:
                error_message = "Please enter a valid tracking code."

        elif action == "clear":
            request.session.pop("tracked_code_hash", None)
            return redirect("track_complaint")

        elif action == "reply" and active_code_hash:
            cred = TrackingCredential.objects.select_related("complaint").filter(
                code_hash=active_code_hash
            ).first()
            if cred:
                reply_form = AnonymousReplyForm(request.POST)
                if reply_form.is_valid():
                    ct, nonce = encrypt_text(
                        reply_form.cleaned_data["message"], aad=cred.complaint.case_ref
                    )
                    ComplaintResponse.objects.create(
                        complaint=cred.complaint,
                        sender_type=ComplaintResponse.SenderType.REPORTER,
                        author=None,
                        author_alias="Anonymous Reporter",
                        message_ciphertext=ct,
                        message_nonce=nonce,
                    )
                    messages.success(request, "Your anonymous reply has been encrypted and sent.")
                    return redirect("track_complaint")

        elif action == "verify_history" and active_code_hash:
            verification_result = verify_audit_chain()

    if active_code_hash:
        cred = TrackingCredential.objects.select_related("complaint").filter(
            code_hash=active_code_hash
        ).first()
        if cred:
            complaint = cred.complaint
            try:
                decrypted_description = decrypt_text(
                    complaint.description_ciphertext,
                    complaint.description_nonce,
                    aad=complaint.case_ref,
                )
            except DecryptionError:
                decrypted_description = "[Unable to decrypt description: integrity check failed.]"

            for resp in complaint.responses.order_by("created_at"):
                try:
                    body = decrypt_text(
                        resp.message_ciphertext,
                        resp.message_nonce,
                        aad=complaint.case_ref,
                    )
                except DecryptionError:
                    body = "[Unable to decrypt message: integrity check failed.]"
                decrypted_responses.append(
                    {
                        "sender_type": resp.sender_type,
                        "author_alias": resp.author_alias,
                        "message": body,
                        "created_at": resp.created_at,
                    }
                )

            # Watch the Watchers: chronological safe access history (no internal secrets/IPs)
            access_history = list(
                AuditEvent.objects.filter(complaint=complaint).order_by("sequence_number")
            )

    return render(
        request,
        "complaints/track.html",
        {
            "lookup_form": lookup_form,
            "reply_form": reply_form,
            "complaint": complaint,
            "decrypted_description": decrypted_description,
            "decrypted_responses": decrypted_responses,
            "access_history": access_history,
            "verification_result": verification_result,
            "error_message": error_message,
            "rate_limit_error": rate_limit_error,
        },
    )
