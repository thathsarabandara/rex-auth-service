import logging
from datetime import timedelta
from typing import NoReturn

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models.login_attempt import LoginAttempt
from app.models.user import User
from app.models.user_profile import UserProfile
from app.models.verification import EmailVerificationSession
from app.services.outbox_service import OutboxService
from app.services.security_service import SecurityService
from app.services.token_service import TokenService
from app.utils.dates import utc_now
from app.utils.otp import generate_otp, generate_secure_token, hash_sha256
from app.utils.passwords import hash_password, verify_password

logger = logging.getLogger(__name__)

class AuthService:
    @staticmethod
    def register_user(db: Session, username: str, email: str, password: str) -> dict:
        """Register a new user in the PENDING_VERIFICATION state and generate an OTP."""
        email_normalized = email.strip().lower()
        username_normalized = username.strip()

        # Check uniqueness
        if db.query(User).filter(User.email == email_normalized).first():
            raise HTTPException(status_code=400, detail="Email already registered")
        if db.query(User).filter(User.username == username_normalized).first():
            raise HTTPException(status_code=400, detail="Username already taken")

        # Hash password and create user
        pwd_hash = hash_password(password)
        user = User(
            username=username_normalized,
            email=email_normalized,
            password_hash=pwd_hash,
            status="PENDING_VERIFICATION",
            email_verified=False
        )
        db.add(user)
        db.flush()  # Generate user.id

        # Create empty profile
        profile = UserProfile(user_id=user.id)
        db.add(profile)

        # Generate OTP & Temporary Verification Token
        otp_code = generate_otp()
        temp_token = generate_secure_token()
        
        otp_hash = hash_sha256(otp_code)
        temp_token_hash = hash_sha256(temp_token)
        
        now = utc_now()
        expires_at = now + timedelta(minutes=10)

        verification_session = EmailVerificationSession(
            user_id=user.id,
            email=email_normalized,
            otp_hash=otp_hash,
            temp_token_hash=temp_token_hash,
            attempts=0,
            max_attempts=5,
            expires_at=expires_at
        )
        db.add(verification_session)

        # Transactional outbox events
        # 1. Registration OTP requested email request
        OutboxService.create_event(
            db=db,
            aggregate_type="User",
            aggregate_id=user.id,
            topic="rex.notification.auth.registration-otp.requested.v1",
            event_key=user.id,
            payload={
                "email": email_normalized,
                "otp": otp_code,
                "temp_token": temp_token,
                "expires_in": 600
            }
        )

        # 2. Internal User Registered event
        OutboxService.create_event(
            db=db,
            aggregate_type="User",
            aggregate_id=user.id,
            topic="rex.auth.user.registered.v1",
            event_key=user.id,
            payload={
                "user_id": user.id,
                "username": username_normalized,
                "email": email_normalized,
                "created_at": now.isoformat()
            }
        )

        db.commit()

        return {
            "message": "Verification OTP requested",
            "temp_token": temp_token,
            "expires_in": 600
        }

    @staticmethod
    def verify_email(db: Session, email: str, otp: str, temp_token: str, ip_address: str | None = None, user_agent: str | None = None) -> dict:
        """Verify the user's email using the OTP and temporary token, then activate the account."""
        email_normalized = email.strip().lower()
        temp_token_hash = hash_sha256(temp_token)
        otp_hash = hash_sha256(otp)
        
        now = utc_now()

        # Find the active verification session
        session = (
            db.query(EmailVerificationSession)
            .filter(
                EmailVerificationSession.email == email_normalized,
                EmailVerificationSession.temp_token_hash == temp_token_hash,
                EmailVerificationSession.used_at.is_(None)
            )
            .first()
        )

        if not session:
            raise HTTPException(status_code=400, detail="Invalid email or verification session")

        if session.expires_at < now:
            raise HTTPException(status_code=400, detail="Verification session has expired")

        if session.attempts >= session.max_attempts:
            raise HTTPException(status_code=400, detail="Too many failed verification attempts")

        # Increment verification attempts
        session.attempts += 1
        db.flush()

        # Validate OTP
        if session.otp_hash != otp_hash:
            db.commit()
            raise HTTPException(status_code=400, detail="Invalid OTP code")

        # Mark verification session as used
        session.used_at = now

        # Update User
        user = db.query(User).filter(User.id == session.user_id).first()
        if not user:
            raise HTTPException(status_code=400, detail="User not found")

        user.email_verified = True
        user.status = "ACTIVE"
        db.flush()

        # Record Security Event
        SecurityService.record_security_event(
            db=db,
            user_id=user.id,
            event_type="EMAIL_VERIFIED",
            event_status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent
        )

        # Create Authentication Session
        access_token, refresh_token, auth_session = TokenService.create_session(
            db=db,
            user=user,
            ip_address=ip_address,
            user_agent=user_agent
        )

        # Transactional outbox events
        # 1. Welcome email event
        OutboxService.create_event(
            db=db,
            aggregate_type="User",
            aggregate_id=user.id,
            topic="rex.notification.auth.welcome.requested.v1",
            event_key=user.id,
            payload={
                "email": user.email,
                "username": user.username
            }
        )

        # 2. Internal email verified event
        OutboxService.create_event(
            db=db,
            aggregate_type="User",
            aggregate_id=user.id,
            topic="rex.auth.user.email-verified.v1",
            event_key=user.id,
            payload={
                "user_id": user.id,
                "email": user.email,
                "verified_at": now.isoformat()
            }
        )

        db.commit()

        return {
            "user_id": user.id,
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "access_token_expires_in": 86400,
            "refresh_token_expires_in": 2592000
        }

    @staticmethod
    def resend_otp(db: Session, email: str, temp_token: str) -> dict:
        """Invalidate the previous OTP and issue a new one after checking the cooldown."""
        email_normalized = email.strip().lower()
        temp_token_hash = hash_sha256(temp_token)
        now = utc_now()

        # Locate verification session
        session = (
            db.query(EmailVerificationSession)
            .filter(
                EmailVerificationSession.email == email_normalized,
                EmailVerificationSession.temp_token_hash == temp_token_hash,
                EmailVerificationSession.used_at.is_(None)
            )
            .first()
        )

        if not session:
            raise HTTPException(status_code=400, detail="Invalid verification session")

        # Cooldown check: 60 seconds
        cooldown_end = session.created_at + timedelta(seconds=60)
        if now < cooldown_end:
            time_left = int((cooldown_end - now).total_seconds())
            raise HTTPException(
                status_code=429,
                detail=f"Please wait {time_left} seconds before requesting a new OTP"
            )

        # Invalidate previous OTP session
        session.used_at = now

        # Generate new OTP & Temporary token
        new_otp = generate_otp()
        new_temp_token = generate_secure_token()
        
        new_otp_hash = hash_sha256(new_otp)
        new_temp_token_hash = hash_sha256(new_temp_token)
        expires_at = now + timedelta(minutes=10)

        new_session = EmailVerificationSession(
            user_id=session.user_id,
            email=email_normalized,
            otp_hash=new_otp_hash,
            temp_token_hash=new_temp_token_hash,
            attempts=0,
            max_attempts=5,
            expires_at=expires_at
        )
        db.add(new_session)

        # Publish outbox notification event
        OutboxService.create_event(
            db=db,
            aggregate_type="User",
            aggregate_id=session.user_id,
            topic="rex.notification.auth.registration-otp.requested.v1",
            event_key=session.user_id,
            payload={
                "email": email_normalized,
                "otp": new_otp,
                "temp_token": new_temp_token,
                "expires_in": 600
            }
        )

        db.commit()

        return {
            "message": "A new verification OTP has been requested",
            "temp_token": new_temp_token,
            "expires_in": 600
        }

    @staticmethod
    def login_user(db: Session, email: str, password: str, ip_address: str | None = None, user_agent: str | None = None) -> dict:
        """Authenticate user credentials, managing lockouts and login tracking."""
        email_normalized = email.strip().lower()
        now = utc_now()

        # Find user
        user = db.query(User).filter(User.email == email_normalized).first()
        
        # Helper to log failed attempts
        def log_failure(user_obj: User | None, reason: str) -> NoReturn:
            attempt = LoginAttempt(
                user_id=user_obj.id if user_obj else None,
                attempted_email=email_normalized,
                ip_address=ip_address,
                user_agent=user_agent,
                successful=False,
                failure_reason=reason
            )
            db.add(attempt)
            
            if user_obj:
                OutboxService.create_event(
                    db=db,
                    aggregate_type="User",
                    aggregate_id=user_obj.id,
                    topic="rex.auth.user.login-failed.v1",
                    event_key=user_obj.id,
                    payload={
                        "user_id": user_obj.id,
                        "email": email_normalized,
                        "reason": reason,
                        "ip_address": ip_address,
                        "user_agent": user_agent,
                        "attempted_at": now.isoformat()
                    }
                )
            db.commit()
            
            # Return generic error message to client
            raise HTTPException(
                status_code=401,
                detail="Invalid credentials or account temporarily unavailable"
            )

        if not user:
            # Fake hash check to prevent timing attacks
            verify_password("dummy-hash", "dummy-pass")
            log_failure(None, "USER_NOT_FOUND")

        if user.status in ("DISABLED", "DELETED"):
            log_failure(user, f"USER_STATUS_{user.status}")

        # Account Lock Status check
        if user.status == "TEMPORARILY_LOCKED":
            if user.locked_until and user.locked_until > now:
                log_failure(user, "ACCOUNT_LOCKED")
            else:
                # Lockout expired, reset user status
                user.status = "ACTIVE"
                db.flush()

        # Verify Password
        if not verify_password(user.password_hash, password):
            # Password mismatch: increment counters
            user.failed_login_count += 1
            
            # Suspect check
            if user.failed_login_count >= 6:
                # Require password reset (suspicious attempts)
                user.status = "TEMPORARILY_LOCKED"
                user.locked_until = now + timedelta(hours=24) # Lock for 24 hours or until password reset
                
                # Record security event
                SecurityService.record_security_event(
                    db=db,
                    user_id=user.id,
                    event_type="SUSPICIOUS_LOGIN_ATTEMPTS",
                    event_status="REQUIRE_PASSWORD_RESET",
                    ip_address=ip_address,
                    user_agent=user_agent
                )
                OutboxService.create_event(
                    db=db,
                    aggregate_type="User",
                    aggregate_id=user.id,
                    topic="rex.notification.auth.account-locked.requested.v1",
                    event_key=user.id,
                    payload={
                        "email": user.email,
                        "reason": "Suspicious login attempts detected. Password reset required.",
                        "locked_until": user.locked_until.isoformat()
                    }
                )
                OutboxService.create_event(
                    db=db,
                    aggregate_type="User",
                    aggregate_id=user.id,
                    topic="rex.auth.user.account-locked.v1",
                    event_key=user.id,
                    payload={
                        "user_id": user.id,
                        "reason": "SUSPICIOUS_LOGIN_ATTEMPTS",
                        "locked_until": user.locked_until.isoformat()
                    }
                )
                log_failure(user, "SUSPICIOUS_ATTEMPTS_LOCKED")
                
            elif user.failed_login_count == 3:
                # Lockout stage 1: 1 hour
                user.status = "TEMPORARILY_LOCKED"
                user.lockout_stage = 1
                user.locked_until = now + timedelta(hours=1)
                
                OutboxService.create_event(
                    db=db,
                    aggregate_type="User",
                    aggregate_id=user.id,
                    topic="rex.notification.auth.account-locked.requested.v1",
                    event_key=user.id,
                    payload={
                        "email": user.email,
                        "reason": "3 failed login attempts. Locked for 1 hour.",
                        "locked_until": user.locked_until.isoformat()
                    }
                )
                OutboxService.create_event(
                    db=db,
                    aggregate_type="User",
                    aggregate_id=user.id,
                    topic="rex.auth.user.account-locked.v1",
                    event_key=user.id,
                    payload={
                        "user_id": user.id,
                        "reason": "FAILED_ATTEMPTS_3",
                        "locked_until": user.locked_until.isoformat()
                    }
                )
                log_failure(user, "LOCKOUT_1_HOUR")
                
            elif user.failed_login_count > 3:
                # Lockout stage 2: 6 hours
                user.status = "TEMPORARILY_LOCKED"
                user.lockout_stage = 2
                user.locked_until = now + timedelta(hours=6)
                
                OutboxService.create_event(
                    db=db,
                    aggregate_type="User",
                    aggregate_id=user.id,
                    topic="rex.notification.auth.account-locked.requested.v1",
                    event_key=user.id,
                    payload={
                        "email": user.email,
                        "reason": f"{user.failed_login_count} failed login attempts. Locked for 6 hours.",
                        "locked_until": user.locked_until.isoformat()
                    }
                )
                OutboxService.create_event(
                    db=db,
                    aggregate_type="User",
                    aggregate_id=user.id,
                    topic="rex.auth.user.account-locked.v1",
                    event_key=user.id,
                    payload={
                        "user_id": user.id,
                        "reason": f"FAILED_ATTEMPTS_{user.failed_login_count}",
                        "locked_until": user.locked_until.isoformat()
                    }
                )
                log_failure(user, "LOCKOUT_6_HOURS")
                
            else:
                # 1st or 2nd failure: record only
                log_failure(user, "INVALID_PASSWORD")

        # Reject unverified users (who might be in PENDING_VERIFICATION state)
        if user.status == "PENDING_VERIFICATION" or not user.email_verified:
            log_failure(user, "EMAIL_UNVERIFIED")

        # Successful Login
        user.failed_login_count = 0
        user.lockout_stage = 0
        user.locked_until = None
        user.last_login_at = now
        
        # Log successful attempt
        attempt = LoginAttempt(
            user_id=user.id,
            attempted_email=email_normalized,
            ip_address=ip_address,
            user_agent=user_agent,
            successful=True
        )
        db.add(attempt)

        # Record Security Event
        SecurityService.record_security_event(
            db=db,
            user_id=user.id,
            event_type="LOGIN",
            event_status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent
        )

        # Create session
        access_token, refresh_token, session = TokenService.create_session(
            db=db,
            user=user,
            ip_address=ip_address,
            user_agent=user_agent
        )

        # Publish outbox notification event
        OutboxService.create_event(
            db=db,
            aggregate_type="User",
            aggregate_id=user.id,
            topic="rex.notification.auth.login-alert.requested.v1",
            event_key=user.id,
            payload={
                "email": user.email,
                "ip_address": ip_address,
                "user_agent": user_agent,
                "login_at": now.isoformat()
            }
        )

        # Publish internal login event
        OutboxService.create_event(
            db=db,
            aggregate_type="User",
            aggregate_id=user.id,
            topic="rex.auth.user.logged-in.v1",
            event_key=user.id,
            payload={
                "session_id": session.id,
                "user_id": user.id,
                "ip_address": ip_address,
                "user_agent": user_agent,
                "login_at": now.isoformat()
            }
        )

        db.commit()

        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "access_token_expires_in": 86400,
            "refresh_token_expires_in": 2592000
        }
