from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.config.database import get_db
from app.middleware.auth import get_current_user
from app.models.user import User
from app.schemas.common import MessageResponse
from app.schemas.session import SessionResponse
from app.services.session_service import SessionService

router = APIRouter(prefix="/sessions", tags=["Session Management"])

@router.get(
    "",
    response_model=List[SessionResponse],
    description="List active, non-expired sessions for the authenticated user."
)
def list_sessions(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return SessionService.list_active_sessions(db=db, user_id=current_user.id)

@router.delete(
    "/{session_id}",
    response_model=MessageResponse,
    description="Revoke a selected authentication session belonging to the user."
)
def revoke_session(
    session_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    revoked = SessionService.revoke_session(
        db=db,
        user_id=current_user.id,
        session_id=session_id,
        reason="USER_REVOKED"
    )
    if not revoked:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found or already revoked"
        )
    return {"message": "Session has been successfully revoked"}
