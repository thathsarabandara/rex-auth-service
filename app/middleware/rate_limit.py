import logging
import time

from fastapi import HTTPException, Request

from app.config.redis import get_redis_client

logger = logging.getLogger(__name__)

class RateLimiter:
    def __init__(self, limit: int, window_seconds: int):
        self.limit = limit
        self.window_seconds = window_seconds

    def __call__(self, request: Request):
        redis = get_redis_client()
        if redis is None:
            # If Redis is down, log warning and allow the request to proceed (resilient fallback)
            logger.warning("Redis is not initialized or offline. Rate limiter bypassed.")
            return

        ip = request.client.host if request.client else "unknown"
        path = request.url.path
        key = f"rate_limit:{ip}:{path}"

        try:
            now = time.time()
            pipe = redis.pipeline()
            # Remove timestamps older than current window
            pipe.zremrangebyscore(key, 0, now - self.window_seconds)
            # Count elements remaining
            pipe.zcard(key)
            # Add current request timestamp
            pipe.zadd(key, {str(now): now})
            # Set TTL on key to avoid leaks
            pipe.expire(key, self.window_seconds)
            
            _, count, _, _ = pipe.execute()

            if count > self.limit:
                raise HTTPException(
                    status_code=429,
                    detail="Too many requests. Please try again later."
                )
        except HTTPException:
            raise
        except Exception as e:
            # If redis throws an exception (connection reset etc.), log and bypass to prevent service outage
            logger.error(f"Redis rate limiter exception: {e}")
            return
