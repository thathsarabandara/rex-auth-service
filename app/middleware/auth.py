from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config.database import get_db
from app.models.session import AuthSession
from app.models.user import User
from app.utils.dates import utc_now
from app.utils.tokens import decode_access_token

security = HTTPBearer(auto_error=False)

def get_current_token_payload(credentials: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    """Extract and validate JWT payload from Bearer authentication credentials."""
    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials are required"
        )
    token = credentials.credentials
    payload = decode_access_token(token)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token"
        )
    return payload

def get_current_user_and_session(
    payload: dict = Depends(get_current_token_payload),
    db: Session = Depends(get_db)
) -> tuple[User, AuthSession]:
    """Retrieve the current user and their active session, updating last activity in DB."""
    user_id = payload.get("sub")
    session_id = payload.get("session_id")
    
    if not user_id or not session_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload"
        )
        
    user = db.query(User).filter(User.id == user_id).first()
    if not user or user.status in ("DISABLED", "DELETED"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is disabled or deleted"
        )
        
    session = db.query(AuthSession).filter(
        AuthSession.id == session_id,
        AuthSession.user_id == user_id,
        AuthSession.revoked_at.is_(None)
    ).first()
    
    if not session or session.access_expires_at < utc_now():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has expired or has been revoked"
        )
        
    # Update last activity
    session.last_activity_at = utc_now()
    db.commit()
    
    return user, session

def get_current_user(context: tuple[User, AuthSession] = Depends(get_current_user_and_session)) -> User:
    """Dependency to retrieve only the authenticated User object."""
    return context[0]

def get_current_session(context: tuple[User, AuthSession] = Depends(get_current_user_and_session)) -> AuthSession:
    """Dependency to retrieve only the active AuthSession object."""
    return context[1]
