from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.config.database import get_db
from app.middleware.auth import get_current_session, get_current_user
from app.middleware.rate_limit import RateLimiter
from app.models.session import AuthSession
from app.models.user import User
from app.schemas.auth import (
    LoginRequest,
    LoginResponse,
    ResendOtpRequest,
    ResendOtpResponse,
    TokenRefreshRequest,
    TokenRefreshResponse,
    UserRegisterRequest,
    UserRegisterResponse,
    VerifyEmailRequest,
    VerifyEmailResponse,
)
from app.schemas.common import MessageResponse
from app.services.auth_service import AuthService
from app.services.session_service import SessionService
from app.services.token_service import TokenService

router = APIRouter(prefix="/auth", tags=["Authentication"])

@router.post(
    "/register",
    response_model=UserRegisterResponse,
    status_code=status.HTTP_201_CREATED,
    description="Register a new user account in pending verification status."
)
def register(
    payload: UserRegisterRequest,
    db: Session = Depends(get_db)
):
    return AuthService.register_user(
        db=db,
        username=payload.username,
        email=payload.email,
        password=payload.password
    )

@router.post(
    "/verify-email",
    response_model=VerifyEmailResponse,
    description="Verify registration OTP code and activate the account."
)
def verify_email(
    payload: VerifyEmailRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    ip = request.client.host if request.client else None
    ua = request.headers.get("User-Agent")
    return AuthService.verify_email(
        db=db,
        email=payload.email,
        otp=payload.otp,
        temp_token=payload.temp_token,
        ip_address=ip,
        user_agent=ua
    )

@router.post(
    "/resend-otp",
    response_model=ResendOtpResponse,
    dependencies=[Depends(RateLimiter(limit=3, window_seconds=60))],
    description="Request a new verification OTP code, applying rate limiting and cooldown rules."
)
def resend_otp(
    payload: ResendOtpRequest,
    db: Session = Depends(get_db)
):
    return AuthService.resend_otp(
        db=db,
        email=payload.email,
        temp_token=payload.temp_token
    )

@router.post(
    "/login",
    response_model=LoginResponse,
    description="Authenticate credentials and issue JWT access and secure refresh tokens."
)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    ip = request.client.host if request.client else None
    ua = request.headers.get("User-Agent")
    return AuthService.login_user(
        db=db,
        email=payload.email,
        password=payload.password,
        ip_address=ip,
        user_agent=ua
    )

@router.post(
    "/refresh",
    response_model=TokenRefreshResponse,
    description="Rotate the opaque refresh token and obtain a new JWT access token."
)
def refresh_token(
    payload: TokenRefreshRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    ip = request.client.host if request.client else None
    ua = request.headers.get("User-Agent")
    access_token, refresh_token = TokenService.refresh_session(
        db=db,
        raw_refresh_token=payload.refresh_token,
        user_agent=ua,
        ip_address=ip
    )
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "Bearer",
        "access_token_expires_in": 86400,
        "refresh_token_expires_in": 2592000
    }

@router.post(
    "/logout",
    response_model=MessageResponse,
    description="Revoke the current authentication session."
)
def logout(
    db: Session = Depends(get_db),
    current_session: AuthSession = Depends(get_current_session),
    current_user: User = Depends(get_current_user)
):
    SessionService.revoke_session(
        db=db,
        user_id=current_user.id,
        session_id=current_session.id,
        reason="USER_LOGOUT"
    )
    return {"message": "Successfully logged out from current session"}

@router.post(
    "/logout-all",
    response_model=MessageResponse,
    description="Revoke all active authentication sessions for the current user."
)
def logout_all(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    SessionService.revoke_all_sessions(
        db=db,
        user_id=current_user.id,
        reason="LOGOUT_ALL"
    )
    return {"message": "Successfully logged out from all sessions"}

@router.post(
    "/logout-others",
    response_model=MessageResponse,
    description="Revoke all sessions except the current active session."
)
def logout_others(
    db: Session = Depends(get_db),
    current_session: AuthSession = Depends(get_current_session),
    current_user: User = Depends(get_current_user)
):
    SessionService.revoke_other_sessions(
        db=db,
        user_id=current_user.id,
        current_session_id=current_session.id,
        reason="LOGOUT_OTHERS"
    )
    return {"message": "Successfully logged out from other sessions"}
