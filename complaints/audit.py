"""
Watch the Watchers: Chained HMAC-SHA256 tamper-evident audit logging.

Every sensitive committee/admin action on a complaint creates an AuditEvent linked to
the previous event's HMAC-SHA256 hash. The latest chain head is also persisted in a
protected local checkpoint file outside the SQLite database so deletion of the
latest event(s) is detectable.
"""

import hashlib
import hmac
import json
from datetime import timezone as dt_timezone
from pathlib import Path
from typing import Optional

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from .models import AuditCheckpoint, AuditEvent, CommitteeUser, Complaint, SecurityEvent


def _canonical_event_payload(
    *,
    sequence_number: int,
    case_ref: str,
    actor_alias: str,
    actor_role: str,
    action: str,
    success: bool,
    details_summary: str,
    timestamp_iso: str,
    prev_hash: str,
) -> bytes:
    """Produce deterministic JSON bytes for HMAC-SHA256 computation."""
    payload = {
        "sequence_number": sequence_number,
        "case_ref": case_ref,
        "actor_alias": actor_alias,
        "actor_role": actor_role,
        "action": action,
        "success": bool(success),
        "details_summary": details_summary,
        "timestamp": timestamp_iso,
        "prev_hash": prev_hash,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def compute_event_hmac(payload_bytes: bytes, key: Optional[bytes] = None) -> str:
    """Compute HMAC-SHA256 hex digest using the external audit secret."""
    hmac_key = key if key is not None else settings.SAFEVOICE_AUDIT_HMAC_KEY
    return hmac.new(hmac_key, payload_bytes, hashlib.sha256).hexdigest()


def _compute_checkpoint_hmac(sequence: int, latest_hash: str) -> str:
    msg = json.dumps(
        {"latest_sequence": sequence, "latest_hash": latest_hash},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return compute_event_hmac(msg)


def write_external_checkpoint(sequence: int, latest_hash: str, path: Optional[Path] = None) -> None:
    """Persist the latest chain head to the protected local checkpoint file outside SQLite."""
    cp_path = path if path is not None else Path(settings.SAFEVOICE_CHECKPOINT_FILE)
    cp_path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "latest_sequence": sequence,
        "latest_hash": latest_hash,
        "checkpoint_hmac": _compute_checkpoint_hmac(sequence, latest_hash),
    }
    cp_path.write_text(json.dumps(data, sort_keys=True, indent=2), encoding="utf-8")


def read_external_checkpoint(path: Optional[Path] = None) -> Optional[dict]:
    """Read and authenticate the external checkpoint file. Returns None if missing."""
    cp_path = path if path is not None else Path(settings.SAFEVOICE_CHECKPOINT_FILE)
    if not cp_path.exists():
        return None
    data = json.loads(cp_path.read_text(encoding="utf-8"))
    seq = int(data["latest_sequence"])
    latest_hash = str(data["latest_hash"])
    expected_hmac = _compute_checkpoint_hmac(seq, latest_hash)
    if not hmac.compare_digest(str(data.get("checkpoint_hmac", "")), expected_hmac):
        raise ValueError("External checkpoint file HMAC verification failed.")
    return {"latest_sequence": seq, "latest_hash": latest_hash}


def record_audit_event(
    *,
    complaint: Optional[Complaint],
    case_ref: str,
    actor: Optional[CommitteeUser],
    action: str,
    success: bool = True,
    details_summary: str = "",
) -> AuditEvent:
    """
    Append a new tamper-evident AuditEvent to the HMAC-SHA256 chain.
    Uses atomic DB locking on AuditCheckpoint to guarantee strict sequential ordering.
    """
    actor_alias = actor.display_alias if actor else "System"
    actor_role = actor.get_role_display() if actor else "System"
    now = timezone.now().astimezone(dt_timezone.utc).replace(microsecond=0)
    timestamp_iso = now.isoformat()

    with transaction.atomic():
        checkpoint, _ = AuditCheckpoint.objects.select_for_update().get_or_create(
            id=1,
            defaults={"latest_sequence": 0, "latest_hash": "0" * 64},
        )
        next_seq = checkpoint.latest_sequence + 1
        prev_hash = checkpoint.latest_hash

        payload_bytes = _canonical_event_payload(
            sequence_number=next_seq,
            case_ref=case_ref,
            actor_alias=actor_alias,
            actor_role=actor_role,
            action=action,
            success=success,
            details_summary=details_summary[:255],
            timestamp_iso=timestamp_iso,
            prev_hash=prev_hash,
        )
        event_hash = compute_event_hmac(payload_bytes)

        event = AuditEvent.objects.create(
            sequence_number=next_seq,
            complaint=complaint,
            case_ref=case_ref,
            actor=actor,
            actor_alias=actor_alias,
            actor_role=actor_role,
            action=action,
            success=success,
            details_summary=details_summary[:255],
            timestamp=now,
            prev_hash=prev_hash,
            event_hash=event_hash,
        )

        checkpoint.latest_sequence = next_seq
        checkpoint.latest_hash = event_hash
        checkpoint.save(update_fields=["latest_sequence", "latest_hash", "updated_at"])

        write_external_checkpoint(next_seq, event_hash)

    return event


def verify_audit_chain(
    *,
    check_external_checkpoint: bool = True,
    checkpoint_path: Optional[Path] = None,
) -> dict:
    """
    Verify the entire AuditEvent HMAC-SHA256 chain and compare against the
    protected external checkpoint file.

    Returns a dict with:
      status: "VERIFIED" | "FAILED" | "ERROR"
      message: Human-readable verdict
      total_events: int
      failed_sequence: int | None
    """
    try:
        events = list(AuditEvent.objects.order_by("sequence_number"))
        total = len(events)

        if total == 0:
            if check_external_checkpoint:
                ext = read_external_checkpoint(checkpoint_path)
                if ext is not None and ext["latest_sequence"] != 0:
                    return {
                        "status": "FAILED",
                        "message": "FAILED: Integrity verification failed. All audit events were deleted from the database.",
                        "total_events": 0,
                        "failed_sequence": 1,
                    }
            return {
                "status": "VERIFIED",
                "message": "VERIFIED: No tampering detected (0 events in log).",
                "total_events": 0,
                "failed_sequence": None,
            }

        expected_prev_hash = "0" * 64
        for idx, ev in enumerate(events, start=1):
            if ev.sequence_number != idx:
                return {
                    "status": "FAILED",
                    "message": f"FAILED: Integrity verification failed. Sequence gap or reordering detected at #{idx} (found #{ev.sequence_number}).",
                    "total_events": total,
                    "failed_sequence": idx,
                }
            if not hmac.compare_digest(ev.prev_hash, expected_prev_hash):
                return {
                    "status": "FAILED",
                    "message": f"FAILED: Integrity verification failed. Broken chain link at event #{ev.sequence_number}.",
                    "total_events": total,
                    "failed_sequence": ev.sequence_number,
                }

            ts_iso = ev.timestamp.astimezone(dt_timezone.utc).replace(microsecond=0).isoformat()
            payload_bytes = _canonical_event_payload(
                sequence_number=ev.sequence_number,
                case_ref=ev.case_ref,
                actor_alias=ev.actor_alias,
                actor_role=ev.actor_role,
                action=ev.action,
                success=ev.success,
                details_summary=ev.details_summary,
                timestamp_iso=ts_iso,
                prev_hash=ev.prev_hash,
            )
            recomputed = compute_event_hmac(payload_bytes)
            if not hmac.compare_digest(ev.event_hash, recomputed):
                return {
                    "status": "FAILED",
                    "message": f"FAILED: Integrity verification failed. Event #{ev.sequence_number} was modified.",
                    "total_events": total,
                    "failed_sequence": ev.sequence_number,
                }
            expected_prev_hash = ev.event_hash

        last_event = events[-1]
        db_cp = AuditCheckpoint.objects.filter(id=1).first()
        if db_cp and (
            db_cp.latest_sequence != last_event.sequence_number
            or not hmac.compare_digest(db_cp.latest_hash, last_event.event_hash)
        ):
            return {
                "status": "FAILED",
                "message": "FAILED: Integrity verification failed. Latest database event does not match checkpoint.",
                "total_events": total,
                "failed_sequence": last_event.sequence_number,
            }

        if check_external_checkpoint:
            ext = read_external_checkpoint(checkpoint_path)
            if ext is None:
                return {
                    "status": "FAILED",
                    "message": "FAILED: Integrity verification failed. Protected external checkpoint file is missing.",
                    "total_events": total,
                    "failed_sequence": last_event.sequence_number,
                }
            if (
                ext["latest_sequence"] != last_event.sequence_number
                or not hmac.compare_digest(ext["latest_hash"], last_event.event_hash)
            ):
                return {
                    "status": "FAILED",
                    "message": (
                        f"FAILED: Integrity verification failed. Tail deletion or mismatch detected "
                        f"(DB at #{last_event.sequence_number}, external checkpoint at #{ext['latest_sequence']})."
                    ),
                    "total_events": total,
                    "failed_sequence": ext["latest_sequence"],
                }

        return {
            "status": "VERIFIED",
            "message": f"VERIFIED: No tampering detected across {total} audit event(s).",
            "total_events": total,
            "failed_sequence": None,
        }

    except ValueError as exc:
        return {
            "status": "FAILED",
            "message": f"FAILED: Integrity verification failed. {exc}",
            "total_events": AuditEvent.objects.count(),
            "failed_sequence": None,
        }
    except Exception:
        return {
            "status": "ERROR",
            "message": "ERROR: Verification could not be completed.",
            "total_events": 0,
            "failed_sequence": None,
        }


def log_security_event(
    *,
    event_type: str,
    description: str,
    severity: str = SecurityEvent.Severity.WARNING,
    actor_username: str = "",
) -> SecurityEvent:
    """Record a non-sensitive security monitoring event for the Admin dashboard."""
    return SecurityEvent.objects.create(
        event_type=event_type,
        severity=severity,
        actor_username=actor_username[:150],
        description=description,
    )
