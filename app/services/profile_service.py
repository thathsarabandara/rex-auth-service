import logging

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models.user import User
from app.models.user_profile import UserProfile
from app.schemas.profile import UserProfileResponse, UserProfileUpdateRequest
from app.services.outbox_service import OutboxService
from app.services.storage_service import StorageService
from app.utils.dates import utc_now

logger = logging.getLogger(__name__)

class ProfileService:
    @staticmethod
    def get_profile(db: Session, user: User) -> UserProfileResponse:
        """Fetch a user's full profile details."""
        profile = user.profile
        if not profile:
            # Fallback in case profile doesn't exist
            profile = UserProfile(user_id=user.id)
            db.add(profile)
            db.commit()
            db.refresh(profile)
            
        return UserProfileResponse(
            id=user.id,
            username=user.username,
            email=user.email,
            first_name=profile.first_name,
            last_name=profile.last_name,
            phone_number=profile.phone_number,
            profile_picture_url=profile.profile_picture_url,
            language=profile.language,
            timezone=profile.timezone,
            email_verified=user.email_verified,
            created_at=profile.created_at,
            updated_at=profile.updated_at
        )

    @staticmethod
    def update_profile(db: Session, user: User, update_data: UserProfileUpdateRequest) -> UserProfileResponse:
        """Update user credentials (username) and metadata in the profile."""
        profile = user.profile
        if not profile:
            profile = UserProfile(user_id=user.id)
            db.add(profile)
            
        now = utc_now()
        profile_changed = False
        user_changed = False

        if update_data.username is not None and update_data.username != user.username:
            # Check unique username
            existing = db.query(User).filter(User.username == update_data.username).first()
            if existing:
                raise HTTPException(status_code=400, detail="Username is already taken")
            user.username = update_data.username
            user_changed = True

        if update_data.first_name is not None:
            profile.first_name = update_data.first_name
            profile_changed = True
        if update_data.last_name is not None:
            profile.last_name = update_data.last_name
            profile_changed = True
        if update_data.phone_number is not None:
            profile.phone_number = update_data.phone_number
            profile_changed = True
        if update_data.language is not None:
            profile.language = update_data.language
            profile_changed = True
        if update_data.timezone is not None:
            profile.timezone = update_data.timezone
            profile_changed = True

        if user_changed or profile_changed:
            user.updated_at = now
            profile.updated_at = now
            
            # Publish outbox event
            OutboxService.create_event(
                db=db,
                aggregate_type="UserProfile",
                aggregate_id=user.id,
                topic="rex.auth.user.profile-updated.v1",
                event_key=user.id,
                payload={
                    "user_id": user.id,
                    "username": user.username,
                    "first_name": profile.first_name,
                    "last_name": profile.last_name,
                    "phone_number": profile.phone_number,
                    "language": profile.language,
                    "timezone": profile.timezone,
                    "updated_at": now.isoformat()
                }
            )
            db.commit()
            db.refresh(user)
            db.refresh(profile)
            
        return ProfileService.get_profile(db, user)

    @staticmethod
    def upload_profile_picture(db: Session, user: User, image_bytes: bytes, mime_type: str, size_bytes: int) -> UserProfileResponse:
        """Upload avatar image bytes, save path details on profile, and remove any previous image."""
        profile = user.profile
        if not profile:
            profile = UserProfile(user_id=user.id)
            db.add(profile)

        object_key = f"profiles/{user.id}/avatar.webp"
        
        # Save old key to clean up later
        old_key = profile.profile_picture_object_key

        # Upload
        public_url = StorageService.upload_file(object_key, image_bytes, mime_type)

        now = utc_now()
        profile.profile_picture_url = public_url
        profile.profile_picture_object_key = object_key
        profile.profile_picture_mime_type = mime_type
        profile.profile_picture_size_bytes = size_bytes
        profile.updated_at = now
        user.updated_at = now

        # Publish outbox event
        OutboxService.create_event(
            db=db,
            aggregate_type="UserProfile",
            aggregate_id=user.id,
            topic="rex.auth.user.profile-picture-updated.v1",
            event_key=user.id,
            payload={
                "user_id": user.id,
                "profile_picture_url": public_url,
                "updated_at": now.isoformat()
            }
        )
        db.commit()

        # Delete old file from storage if it is different
        if old_key and old_key != object_key:
            try:
                StorageService.delete_file(old_key)
            except Exception as e:
                logger.error(f"Failed to delete old profile picture {old_key}: {e}")

        return ProfileService.get_profile(db, user)

    @staticmethod
    def delete_profile_picture(db: Session, user: User) -> UserProfileResponse:
        """Delete user's avatar image from storage and clear picture info in DB."""
        profile = user.profile
        if not profile or not profile.profile_picture_object_key:
            return ProfileService.get_profile(db, user)

        object_key = profile.profile_picture_object_key
        
        now = utc_now()
        profile.profile_picture_url = None
        profile.profile_picture_object_key = None
        profile.profile_picture_mime_type = None
        profile.profile_picture_size_bytes = None
        profile.updated_at = now
        user.updated_at = now

        # Publish outbox event
        OutboxService.create_event(
            db=db,
            aggregate_type="UserProfile",
            aggregate_id=user.id,
            topic="rex.auth.user.profile-picture-updated.v1",
            event_key=user.id,
            payload={
                "user_id": user.id,
                "profile_picture_url": None,
                "updated_at": now.isoformat()
            }
        )
        db.commit()

        # Delete from S3 storage
        try:
            StorageService.delete_file(object_key)
        except Exception as e:
            logger.error(f"Failed to delete profile picture {object_key}: {e}")

        return ProfileService.get_profile(db, user)
