from datetime import datetime, timedelta, timezone


def utc_now() -> datetime:
    """Get current naive UTC datetime."""
    return datetime.now(timezone.utc).replace(tzinfo=None)

def has_expired(expires_at: datetime) -> bool:
    """Check if a naive UTC datetime has expired."""
    return utc_now() > expires_at

def get_expiry(minutes: int = 0, hours: int = 0, days: int = 0) -> datetime:
    """Get a naive UTC datetime representing expiration in the future."""
    return utc_now() + timedelta(minutes=minutes, hours=hours, days=days)
