import logging

import redis

from app.config.settings import settings

logger = logging.getLogger(__name__)

redis_client: redis.Redis | None = None

def init_redis():
    global redis_client
    try:
        redis_client = redis.Redis.from_url(
            settings.REDIS_URL,
            decode_responses=True,
            socket_timeout=5
        )
        redis_client.ping()
        logger.info("Connected to Redis successfully")
    except Exception as e:
        logger.error(f"Failed to connect to Redis: {e}")

def close_redis():
    global redis_client
    if redis_client is not None:
        try:
            redis_client.close()
            logger.info("Redis connection closed successfully")
        except Exception as e:
            logger.error(f"Error closing Redis connection: {e}")
        finally:
            redis_client = None

def get_redis_client() -> redis.Redis | None:
    return redis_client
