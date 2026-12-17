"""Small time helpers (all timestamps are timezone-aware UTC)."""
from __future__ import annotations

from datetime import datetime, timezone


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def elapsed_ms(start: datetime, end: datetime | None = None) -> int:
    end = end or utcnow()
    return int((ensure_utc(end) - ensure_utc(start)).total_seconds() * 1000)