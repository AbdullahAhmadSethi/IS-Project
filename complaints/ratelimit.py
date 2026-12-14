"""
Database-backed sliding-window rate limiter for SafeVoice.

Protects:
- Anonymous tracking-code lookups (prevents brute-force guessing)
- Anonymous complaint submissions (prevents spam/DoS)
- Committee login attempts (prevents password brute-force)
"""

from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from .models import RateLimitEntry


def get_client_identifier(request) -> str:
    """
    Extract a client identifier for rate limiting without storing it in audit logs.
    Uses X-Forwarded-For first hop when behind a reverse proxy like Render.
    """
    xff = request.META.get("HTTP_X_FORWARDED_FOR", "")
    if xff:
        return xff.split(",")[0].strip()[:64]
    return (request.META.get("REMOTE_ADDR") or "unknown")[:64]


def check_rate_limit(
    *,
    scope: str,
    identifier: str,
    max_attempts: int,
    window_seconds: int,
    lock_seconds: int | None = None,
) -> tuple[bool, int]:
    """
    Increment counter for (scope, identifier) and return (allowed, retry_after_seconds).
    """
    key = f"{scope}:{identifier}"[:128]
    now = timezone.now()

    with transaction.atomic():
        entry, created = RateLimitEntry.objects.select_for_update().get_or_create(
            key=key,
            defaults={"count": 0, "window_start": now, "locked_until": None},
        )

        if entry.locked_until and entry.locked_until > now:
            retry_after = int((entry.locked_until - now).total_seconds()) + 1
            return False, retry_after

        if (now - entry.window_start).total_seconds() >= window_seconds:
            entry.count = 0
            entry.window_start = now
            entry.locked_until = None

        entry.count += 1
        if entry.count > max_attempts:
            if lock_seconds:
                entry.locked_until = now + timedelta(seconds=lock_seconds)
                retry_after = lock_seconds
            else:
                retry_after = max(1, int(window_seconds - (now - entry.window_start).total_seconds()))
            entry.save(update_fields=["count", "window_start", "locked_until"])
            return False, retry_after

        entry.save(update_fields=["count", "window_start", "locked_until"])
        return True, 0


def reset_rate_limit(scope: str, identifier: str) -> None:
    """Clear a rate limit bucket (e.g., on successful login)."""
    key = f"{scope}:{identifier}"[:128]
    RateLimitEntry.objects.filter(key=key).delete()
