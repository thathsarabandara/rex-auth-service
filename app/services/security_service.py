from sqlalchemy.orm import Session

from app.models.security_event import SecurityEvent


class SecurityService:
    @staticmethod
    def record_security_event(
        db: Session,
        user_id: str | None,
        event_type: str,
        event_status: str,
        ip_address: str | None,
        user_agent: str | None,
        metadata: dict | None = None
    ) -> SecurityEvent:
        """Create and save a security log event in the database."""
        event = SecurityEvent(
            user_id=user_id,
            event_type=event_type,
            event_status=event_status,
            ip_address=ip_address,
            user_agent=user_agent,
            event_metadata=metadata
        )
        db.add(event)
        db.commit()
        db.refresh(event)
        return event

    @staticmethod
    def get_security_activity(db: Session, user_id: str, limit: int = 50) -> list[SecurityEvent]:
        """Fetch recent security activity logs for a user."""
        return (
            db.query(SecurityEvent)
            .filter(SecurityEvent.user_id == user_id)
            .order_by(SecurityEvent.created_at.desc())
            .limit(limit)
            .all()
        )
