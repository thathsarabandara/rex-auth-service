from datetime import datetime, timedelta, timezone

import jwt

from app.config.settings import settings


def generate_access_token(user_id: str, session_id: str, email_verified: bool) -> str:
    """Generate a JWT access token with the specified claims."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "session_id": session_id,
        "email_verified": email_verified,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=settings.ACCESS_TOKEN_EXPIRE_HOURS)).timestamp()),
        "iss": settings.JWT_ISSUER,
        "aud": settings.JWT_AUDIENCE
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)

def decode_access_token(token: str) -> dict | None:
    """Decode and validate a JWT access token."""
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
            audience=settings.JWT_AUDIENCE,
            issuer=settings.JWT_ISSUER
        )
        return payload
    except jwt.PyJWTError:
        return None
