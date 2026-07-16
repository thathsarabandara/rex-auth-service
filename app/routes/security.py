from typing import List

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.config.database import get_db
from app.middleware.auth import get_current_user
from app.models.user import User
from app.schemas.common import SecurityEventResponse
from app.services.security_service import SecurityService

router = APIRouter(prefix="/security", tags=["Security Activity"])

@router.get(
    "/activity",
    response_model=List[SecurityEventResponse],
    description="Retrieve recent security activities and alerts for the logged-in user."
)
def get_security_activity(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return SecurityService.get_security_activity(db=db, user_id=current_user.id)
