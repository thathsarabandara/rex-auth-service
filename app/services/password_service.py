import logging
from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.config.settings import settings
from app.models.password_change import PasswordChangeHistory
from app.models.password_reset import PasswordResetToken
from app.models.user import User
from app.services.outbox_service import OutboxService
from app.services.security_service import SecurityService
from app.services.session_service import SessionService
from app.utils.dates import utc_now
from app.utils.otp import generate_secure_token, hash_sha256
from app.utils.passwords import hash_password, verify_password

logger = logging.getLogger(__name__)

class PasswordService:
    @staticmethod
    def forgot_password(db: Session, email: str, ip_address: str | None = None, user_agent: str | None = None) -> dict:
        """Issue a password reset token and send it via outbox if the user exists."""
        email_normalized = email.strip().lower()
        user = db.query(User).filter(User.email == email_normalized, User.status == "ACTIVE").first()

        # Generic response to prevent user enumeration
        generic_res = {"message": "If the account exists, a password reset link has been requested"}

        if not user:
            logger.info(f"Forgot password requested for non-existent or inactive email: {email_normalized}")
            return generic_res

        # Invalidate previous tokens
        now = utc_now()
        db.query(PasswordResetToken).filter(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.used_at.is_(None)
        ).update({PasswordResetToken.used_at: now}, synchronize_session=False)

        # Generate token
        raw_token = generate_secure_token()
        token_hash = hash_sha256(raw_token)
        expires_at = now + timedelta(minutes=settings.RESET_TOKEN_EXPIRE_MINUTES)

        reset_token = PasswordResetToken(
            user_id=user.id,
            token_hash=token_hash,
            requested_ip=ip_address,
            expires_at=expires_at
        )
        db.add(reset_token)

        # Build url
        reset_url = f"{settings.FRONTEND_RESET_PASSWORD_URL}?token={raw_token}"

        # Write outbox notification request
        OutboxService.create_event(
            db=db,
            aggregate_type="User",
            aggregate_id=user.id,
            topic="rex.notification.auth.password-reset.requested.v1",
            event_key=user.id,
            payload={
                "email": user.email,
                "reset_url": reset_url,
                "token": raw_token,
                "expires_in": settings.RESET_TOKEN_EXPIRE_MINUTES * 60
            }
        )

        # Write internal outbox event
        OutboxService.create_event(
            db=db,
            aggregate_type="User",
            aggregate_id=user.id,
            topic="rex.auth.user.password-reset.v1",
            event_key=user.id,
            payload={
                "user_id": user.id,
                "requested_ip": ip_address,
                "requested_at": now.isoformat()
            }
        )

        db.commit()
        return generic_res

    @staticmethod
    def validate_reset_token(db: Session, raw_token: str) -> dict:
        """Validate a reset token and return its validity and time left."""
        token_hash = hash_sha256(raw_token)
        now = utc_now()

        reset_token = (
            db.query(PasswordResetToken)
            .filter(
                PasswordResetToken.token_hash == token_hash,
                PasswordResetToken.used_at.is_(None)
            )
            .first()
        )

        if not reset_token or reset_token.expires_at < now:
            return {"valid": False, "expires_in": 0}

        time_left = int((reset_token.expires_at - now).total_seconds())
        return {"valid": True, "expires_in": time_left}

    @staticmethod
    def reset_password(db: Session, raw_token: str, new_password: str, ip_address: str | None = None, user_agent: str | None = None) -> dict:
        """Reset a user's password using a reset token, revoking all existing sessions."""
        token_hash = hash_sha256(raw_token)
        now = utc_now()

        reset_token = (
            db.query(PasswordResetToken)
            .filter(
                PasswordResetToken.token_hash == token_hash,
                PasswordResetToken.used_at.is_(None)
            )
            .first()
        )

        if not reset_token or reset_token.expires_at < now:
            raise HTTPException(status_code=400, detail="Invalid or expired password reset token")

        user = db.query(User).filter(User.id == reset_token.user_id, User.status == "ACTIVE").first()
        if not user:
            raise HTTPException(status_code=400, detail="User account is unavailable")

        # Update password hash
        user.password_hash = hash_password(new_password)
        reset_token.used_at = now
        
        # Save change history
        history = PasswordChangeHistory(
            user_id=user.id,
            change_reason="FORGOT_PASSWORD_RESET",
            source_ip=ip_address,
            user_agent=user_agent
        )
        db.add(history)

        # Record Security Event
        SecurityService.record_security_event(
            db=db,
            user_id=user.id,
            event_type="PASSWORD_RESET",
            event_status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent
        )

        # Revoke all sessions
        SessionService.revoke_all_sessions(db, user.id, reason="PASSWORD_RESET_REVOKED")

        # Outbox notifications
        OutboxService.create_event(
            db=db,
            aggregate_type="User",
            aggregate_id=user.id,
            topic="rex.notification.auth.password-changed.requested.v1",
            event_key=user.id,
            payload={
                "email": user.email,
                "reason": "FORGOT_PASSWORD_RESET",
                "changed_at": now.isoformat()
            }
        )

        OutboxService.create_event(
            db=db,
            aggregate_type="User",
            aggregate_id=user.id,
            topic="rex.auth.user.password-changed.v1",
            event_key=user.id,
            payload={
                "user_id": user.id,
                "reason": "FORGOT_PASSWORD_RESET",
                "ip_address": ip_address,
                "changed_at": now.isoformat()
            }
        )

        db.commit()
        return {"message": "Password has been reset successfully"}

    @staticmethod
    def change_password(db: Session, user: User, current_password: str, new_password: str, current_session_id: str, ip_address: str | None = None, user_agent: str | None = None) -> dict:
        """Allow an authenticated user to change their password and optionally revoke other sessions."""
        # Verify current password
        if not verify_password(user.password_hash, current_password):
            raise HTTPException(status_code=400, detail="Incorrect current password")

        now = utc_now()
        user.password_hash = hash_password(new_password)

        # Save change history
        history = PasswordChangeHistory(
            user_id=user.id,
            change_reason="AUTHENTICATED_CHANGE",
            source_ip=ip_address,
            user_agent=user_agent
        )
        db.add(history)

        # Record Security Event
        SecurityService.record_security_event(
            db=db,
            user_id=user.id,
            event_type="PASSWORD_CHANGE",
            event_status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent
        )

        # Revoke other sessions (Security Best Practice)
        SessionService.revoke_other_sessions(db, user.id, current_session_id, reason="PASSWORD_CHANGED_REVOKED")

        # Outbox notifications
        OutboxService.create_event(
            db=db,
            aggregate_type="User",
            aggregate_id=user.id,
            topic="rex.notification.auth.password-changed.requested.v1",
            event_key=user.id,
            payload={
                "email": user.email,
                "reason": "AUTHENTICATED_CHANGE",
                "changed_at": now.isoformat()
            }
        )

        OutboxService.create_event(
            db=db,
            aggregate_type="User",
            aggregate_id=user.id,
            topic="rex.auth.user.password-changed.v1",
            event_key=user.id,
            payload={
                "user_id": user.id,
                "reason": "AUTHENTICATED_CHANGE",
                "ip_address": ip_address,
                "changed_at": now.isoformat()
            }
        )

        db.commit()
        return {"message": "Password changed successfully"}
