from datetime import datetime, timezone

def utcnow():
    """Return current UTC time with timezone awareness."""
    return datetime.now(timezone.utc)

def ensure_aware(dt: datetime) -> datetime:
    """Ensure datetime is timezone-aware (convert naive to UTC)."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt
