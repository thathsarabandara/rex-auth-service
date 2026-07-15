import logging

from minio import Minio

from app.config.settings import settings

logger = logging.getLogger(__name__)

storage_client: Minio | None = None

def init_storage():
    global storage_client
    if settings.APP_ENV == "test":
        logger.info("Skipping MinIO storage initialization in test environment")
        return
    try:
        storage_client = Minio(
            endpoint=settings.MINIO_ENDPOINT,
            access_key=settings.MINIO_ACCESS_KEY,
            secret_key=settings.MINIO_SECRET_KEY,
            secure=settings.MINIO_SECURE
        )
        found = storage_client.bucket_exists(settings.MINIO_BUCKET)
        if not found:
            storage_client.make_bucket(settings.MINIO_BUCKET)
            logger.info(f"Created MinIO bucket '{settings.MINIO_BUCKET}'")
        else:
            logger.info(f"MinIO bucket '{settings.MINIO_BUCKET}' verified")
    except Exception as e:
        logger.error(f"Failed to connect to MinIO client: {e}")

def get_storage_client() -> Minio | None:
    return storage_client
