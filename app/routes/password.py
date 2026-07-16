from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.config.database import get_db
from app.middleware.auth import get_current_session, get_current_user
from app.middleware.rate_limit import RateLimiter
from app.models.session import AuthSession
from app.models.user import User
from app.schemas.common import MessageResponse
from app.schemas.password import (
    ChangePasswordRequest,
    ForgotPasswordRequest,
    ResetPasswordRequest,
    ValidateResetTokenRequest,
    ValidateResetTokenResponse,
)
from app.services.password_service import PasswordService

router = APIRouter(prefix="/password", tags=["Password Management"])

@router.post(
    "/forgot",
    response_model=MessageResponse,
    dependencies=[Depends(RateLimiter(limit=3, window_seconds=60))],
    description="Request a password reset link. Returns generic message regardless of email existence."
)
def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    ip = request.client.host if request.client else None
    ua = request.headers.get("User-Agent")
    return PasswordService.forgot_password(
        db=db,
        email=payload.email,
        ip_address=ip,
        user_agent=ua
    )

@router.post(
    "/reset-token/validate",
    response_model=ValidateResetTokenResponse,
    description="Validate if a password reset token is active and unexpired."
)
def validate_reset_token(
    payload: ValidateResetTokenRequest,
    db: Session = Depends(get_db)
):
    return PasswordService.validate_reset_token(
        db=db,
        raw_token=payload.reset_token
    )

@router.post(
    "/reset",
    response_model=MessageResponse,
    description="Submit a new password using a valid reset token."
)
def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    ip = request.client.host if request.client else None
    ua = request.headers.get("User-Agent")
    return PasswordService.reset_password(
        db=db,
        raw_token=payload.reset_token,
        new_password=payload.new_password,
        ip_address=ip,
        user_agent=ua
    )

@router.post(
    "/change",
    response_model=MessageResponse,
    description="Change password for the current authenticated user, revoking other sessions."
)
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    current_session: AuthSession = Depends(get_current_session)
):
    ip = request.client.host if request.client else None
    ua = request.headers.get("User-Agent")
    return PasswordService.change_password(
        db=db,
        user=current_user,
        current_password=payload.current_password,
        new_password=payload.new_password,
        current_session_id=current_session.id,
        ip_address=ip,
        user_agent=ua
    )
