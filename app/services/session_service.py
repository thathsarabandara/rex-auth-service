from sqlalchemy.orm import Session

from app.models.session import AuthSession
from app.services.outbox_service import OutboxService
from app.utils.dates import utc_now


class SessionService:
    @staticmethod
    def list_active_sessions(db: Session, user_id: str) -> list[AuthSession]:
        """List all active, non-expired sessions for a user."""
        now = utc_now()
        return (
            db.query(AuthSession)
            .filter(
                AuthSession.user_id == user_id,
                AuthSession.revoked_at.is_(None),
                AuthSession.refresh_expires_at > now
            )
            .all()
        )

    @staticmethod
    def revoke_session(db: Session, user_id: str, session_id: str, reason: str = "REVOKED") -> bool:
        """Revoke a specific session for a user."""
        now = utc_now()
        session = (
            db.query(AuthSession)
            .filter(
                AuthSession.id == session_id,
                AuthSession.user_id == user_id,
                AuthSession.revoked_at.is_(None)
            )
            .first()
        )
        if not session:
            return False
            
        session.revoked_at = now
        session.revocation_reason = reason
        
        # Publish outbox event
        OutboxService.create_event(
            db=db,
            aggregate_type="Session",
            aggregate_id=session_id,
            topic="rex.auth.session.revoked.v1",
            event_key=user_id,
            payload={
                "session_id": session_id,
                "user_id": user_id,
                "reason": reason,
                "revoked_at": now.isoformat()
            }
        )
        db.commit()
        return True

    @staticmethod
    def revoke_all_sessions(db: Session, user_id: str, reason: str = "LOGOUT_ALL") -> int:
        """Revoke all active sessions for a user."""
        now = utc_now()
        active_sessions = SessionService.list_active_sessions(db, user_id)
        for session in active_sessions:
            session.revoked_at = now
            session.revocation_reason = reason
            
            OutboxService.create_event(
                db=db,
                aggregate_type="Session",
                aggregate_id=session.id,
                topic="rex.auth.session.revoked.v1",
                event_key=user_id,
                payload={
                    "session_id": session.id,
                    "user_id": user_id,
                    "reason": reason,
                    "revoked_at": now.isoformat()
                }
            )
        db.commit()
        return len(active_sessions)

    @staticmethod
    def revoke_other_sessions(db: Session, user_id: str, current_session_id: str, reason: str = "LOGOUT_OTHERS") -> int:
        """Revoke all active sessions for a user except the current session."""
        now = utc_now()
        active_sessions = SessionService.list_active_sessions(db, user_id)
        revoked_count = 0
        for session in active_sessions:
            if session.id == current_session_id:
                continue
            session.revoked_at = now
            session.revocation_reason = reason
            revoked_count += 1
            
            OutboxService.create_event(
                db=db,
                aggregate_type="Session",
                aggregate_id=session.id,
                topic="rex.auth.session.revoked.v1",
                event_key=user_id,
                payload={
                    "session_id": session.id,
                    "user_id": user_id,
                    "reason": reason,
                    "revoked_at": now.isoformat()
                }
            )
        db.commit()
        return revoked_count
