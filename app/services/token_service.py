import logging
from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.config.settings import settings
from app.models.session import AuthSession
from app.models.user import User
from app.services.outbox_service import OutboxService
from app.services.security_service import SecurityService
from app.utils.dates import utc_now
from app.utils.otp import generate_secure_token, hash_sha256
from app.utils.tokens import generate_access_token

logger = logging.getLogger(__name__)

class TokenService:
    @staticmethod
    def create_session(
        db: Session,
        user: User,
        device_name: str | None = None,
        user_agent: str | None = None,
        ip_address: str | None = None
    ) -> tuple[str, str, AuthSession]:
        """Create a new authenticated session for a user and generate tokens."""
        raw_refresh_token = generate_secure_token()
        refresh_hash = hash_sha256(raw_refresh_token)
        
        now = utc_now()
        access_expiry = now + timedelta(hours=settings.ACCESS_TOKEN_EXPIRE_HOURS)
        refresh_expiry = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
        
        session = AuthSession(
            user_id=user.id,
            refresh_token_hash=refresh_hash,
            device_name=device_name,
            user_agent=user_agent,
            ip_address=ip_address,
            access_expires_at=access_expiry,
            refresh_expires_at=refresh_expiry
        )
        db.add(session)
        db.commit()
        db.refresh(session)
        
        # Generate access token using the session's ID
        access_token = generate_access_token(
            user_id=user.id,
            session_id=session.id,
            email_verified=user.email_verified
        )
        
        return access_token, raw_refresh_token, session

    @staticmethod
    def refresh_session(
        db: Session,
        raw_refresh_token: str,
        user_agent: str | None = None,
        ip_address: str | None = None
    ) -> tuple[str, str]:
        """Rotate the refresh token and issue a new access token, with reuse detection."""
        token_hash = hash_sha256(raw_refresh_token)
        now = utc_now()
        
        # Find the session matching this refresh token
        session = db.query(AuthSession).filter(AuthSession.refresh_token_hash == token_hash).first()
        
        if not session:
            logger.warning("Attempted refresh with unknown refresh token")
            raise HTTPException(status_code=401, detail="Invalid refresh token")
            
        user = db.query(User).filter(User.id == session.user_id).first()
        if not user or user.status in ("DISABLED", "DELETED"):
            raise HTTPException(status_code=401, detail="User account is disabled or deleted")
            
        # Detect Reuse: Session is already revoked
        if session.revoked_at is not None:
            if session.revocation_reason == "ROTATED":
                logger.critical(f"Reuse of rotated refresh token detected for user {session.user_id}!")
                
                # Revoke all active sessions for this user due to suspected breach
                active_sessions = (
                    db.query(AuthSession)
                    .filter(
                        AuthSession.user_id == session.user_id,
                        AuthSession.revoked_at.is_(None)
                    )
                    .all()
                )
                for active_s in active_sessions:
                    active_s.revoked_at = now
                    active_s.revocation_reason = "BREACH_REVOCATION"
                    
                    OutboxService.create_event(
                        db=db,
                        aggregate_type="Session",
                        aggregate_id=active_s.id,
                        topic="rex.auth.session.revoked.v1",
                        event_key=session.user_id,
                        payload={
                            "session_id": active_s.id,
                            "user_id": session.user_id,
                            "reason": "BREACH_REVOCATION",
                            "revoked_at": now.isoformat()
                        }
                    )
                
                SecurityService.record_security_event(
                    db=db,
                    user_id=session.user_id,
                    event_type="REFRESH_TOKEN_REUSE_ATTEMPT",
                    event_status="BREACH",
                    ip_address=ip_address,
                    user_agent=user_agent,
                    metadata={"revoked_session_id": session.id}
                )
                db.commit()
                
            raise HTTPException(status_code=401, detail="Invalid refresh token")
            
        # Validate Expiry
        if session.refresh_expires_at < now:
            session.revoked_at = now
            session.revocation_reason = "EXPIRED"
            db.commit()
            raise HTTPException(status_code=401, detail="Refresh token has expired")
            
        # Rotate: Create a new session (revoking the old one)
        raw_new_refresh = generate_secure_token()
        new_hash = hash_sha256(raw_new_refresh)
        
        # Mark old session as revoked due to rotation
        session.revoked_at = now
        session.revocation_reason = "ROTATED"
        
        # Create new session
        access_expiry = now + timedelta(hours=settings.ACCESS_TOKEN_EXPIRE_HOURS)
        refresh_expiry = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
        
        new_session = AuthSession(
            user_id=session.user_id,
            refresh_token_hash=new_hash,
            device_name=session.device_name,
            user_agent=user_agent or session.user_agent,
            ip_address=ip_address or session.ip_address,
            access_expires_at=access_expiry,
            refresh_expires_at=refresh_expiry
        )
        db.add(new_session)
        db.commit()
        db.refresh(new_session)
        
        # Generate new access token
        new_access = generate_access_token(
            user_id=session.user_id,
            session_id=new_session.id,
            email_verified=user.email_verified
        )
        
        # Publish internal refresh event
        OutboxService.create_event(
            db=db,
            aggregate_type="Session",
            aggregate_id=new_session.id,
            topic="rex.auth.user.logged-in.v1",
            event_key=session.user_id,
            payload={
                "session_id": new_session.id,
                "user_id": session.user_id,
                "refreshed": True
            }
        )
        db.commit()
        
        return new_access, raw_new_refresh
