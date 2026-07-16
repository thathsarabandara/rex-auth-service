from fastapi import APIRouter, Depends, File, UploadFile
from sqlalchemy.orm import Session

from app.config.database import get_db
from app.config.settings import settings
from app.middleware.auth import get_current_user
from app.models.user import User
from app.schemas.profile import UserProfileResponse, UserProfileUpdateRequest
from app.services.profile_service import ProfileService
from app.utils.files import validate_and_process_image

router = APIRouter(prefix="/profile", tags=["User Profile"])

@router.get(
    "/me",
    response_model=UserProfileResponse,
    description="Retrieve the current user's profile information."
)
def get_my_profile(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return ProfileService.get_profile(db=db, user=current_user)

@router.patch(
    "/me",
    response_model=UserProfileResponse,
    description="Update non-sensitive fields in the current user's profile."
)
def update_my_profile(
    payload: UserProfileUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return ProfileService.update_profile(db=db, user=current_user, update_data=payload)

@router.post(
    "/me/picture",
    response_model=UserProfileResponse,
    description="Upload or replace the user's avatar image (max 5 MB, resized, converted to WebP)."
)
def upload_profile_picture(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    processed_bytes, mime, size = validate_and_process_image(
        upload_file=file,
        max_size_mb=settings.PROFILE_IMAGE_MAX_SIZE_MB
    )
    return ProfileService.upload_profile_picture(
        db=db,
        user=current_user,
        image_bytes=processed_bytes,
        mime_type=mime,
        size_bytes=size
    )

@router.delete(
    "/me/picture",
    response_model=UserProfileResponse,
    description="Remove the user's avatar image from storage and clear profile links."
)
def delete_profile_picture(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return ProfileService.delete_profile_picture(db=db, user=current_user)
