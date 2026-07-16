from fastapi import APIRouter, Depends, HTTPException, Response, status
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config.database import get_db
from app.config.kafka import get_kafka_producer
from app.config.redis import get_redis_client
from app.config.settings import settings
from app.config.storage import get_storage_client

router = APIRouter(tags=["Health & Metrics"])

@router.get("/health/live", description="Check process availability.")
def live_check():
    return {"status": "ok"}

@router.get("/health/ready", description="Check MySQL, Redis, Kafka, and MinIO availability.")
def ready_check(db: Session = Depends(get_db)):
    failures = {}

    # 1. MySQL Check
    try:
        db.execute(text("SELECT 1"))
    except Exception as e:
        failures["mysql"] = str(e)

    # 2. Redis Check
    redis_client = get_redis_client()
    if redis_client is None:
        failures["redis"] = "Redis client not initialized"
    else:
        try:
            redis_client.ping()
        except Exception as e:
            failures["redis"] = str(e)

    # 3. Kafka Check (Skip if testing)
    if settings.APP_ENV != "test":
        producer = get_kafka_producer()
        if producer is None:
            failures["kafka"] = "Kafka producer not running"

    # 4. MinIO Check (Skip if testing)
    if settings.APP_ENV != "test":
        storage = get_storage_client()
        if storage is None:
            failures["minio"] = "MinIO client not initialized"
        else:
            try:
                storage.bucket_exists(settings.MINIO_BUCKET)
            except Exception as e:
                failures["minio"] = str(e)

    if failures:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"status": "unready", "failures": failures}
        )

    return {"status": "ready"}

@router.get("/metrics", description="Expose Prometheus-compatible metrics.")
def get_metrics():
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
