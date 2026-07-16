import io
import logging

from app.config.settings import settings
from app.config.storage import get_storage_client

logger = logging.getLogger(__name__)

class StorageService:
    @staticmethod
    def upload_file(object_key: str, data: bytes, content_type: str) -> str:
        """Upload a file to MinIO storage and return its public URL."""
        client = get_storage_client()
        protocol = "https" if settings.MINIO_SECURE else "http"
        default_url = f"{protocol}://{settings.MINIO_ENDPOINT}/{settings.MINIO_BUCKET}/{object_key}"
        
        if client is None:
            logger.info(f"[MOCK STORAGE] Uploaded file to {object_key} ({len(data)} bytes, {content_type})")
            return default_url
            
        try:
            client.put_object(
                bucket_name=settings.MINIO_BUCKET,
                object_name=object_key,
                data=io.BytesIO(data),
                length=len(data),
                content_type=content_type
            )
            logger.info(f"Successfully uploaded {object_key} to MinIO")
            return default_url
        except Exception as e:
            logger.error(f"Failed to upload file to MinIO: {e}")
            raise

    @staticmethod
    def delete_file(object_key: str) -> None:
        """Delete a file from MinIO storage."""
        client = get_storage_client()
        if client is None:
            logger.info(f"[MOCK STORAGE] Deleted file {object_key}")
            return
            
        try:
            client.remove_object(
                bucket_name=settings.MINIO_BUCKET,
                object_name=object_key
            )
            logger.info(f"Successfully deleted {object_key} from MinIO")
        except Exception as e:
            logger.error(f"Failed to delete file from MinIO: {e}")
            raise
