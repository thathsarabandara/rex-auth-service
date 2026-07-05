from datetime import datetime, timezone
from flask import current_app
from flask_jwt_extended import create_access_token, create_refresh_token, decode_token

from app.extensions import db
from app.models import AuthSession, utcnow
from app.security import hash_token


def issue_tokens(
    user_id: int,
    email: str,
    device_info: str = None,
    ip_address: str = None,
) -> dict:
    """Issue a new pair of access and refresh tokens."""
    additional_claims = {
        "email": email,
    }

    access_token = create_access_token(
        identity=str(user_id), additional_claims=additional_claims
    )
    refresh_token = create_refresh_token(
        identity=str(user_id), additional_claims=additional_claims
    )

    decoded_refresh = decode_token(refresh_token)
    refresh_jti = decoded_refresh["jti"]
    expires_at = datetime.fromtimestamp(decoded_refresh["exp"], tz=timezone.utc)

    secret = current_app.config.get("JWT_SECRET_KEY", "dev-jwt-secret")
    access_token_hash = hash_token(access_token, secret)
    refresh_token_hash = hash_token(refresh_token, secret)

    # Store the refresh token details in AuthSession
    session = AuthSession(
        user_id=user_id,
        access_token=access_token_hash,
        refresh_token=refresh_token_hash,
        refresh_token_jti=refresh_jti,
        expires_at=expires_at,
        device_info=device_info,
        ip_address=ip_address,
    )
    db.session.add(session)
    db.session.commit()

    return access_token, refresh_token


def revoke_session(session: AuthSession):
    session.revoked = True
    db.session.commit()


def revoke_all_sessions(user_id: int):
    AuthSession.query.filter_by(user_id=user_id, revoked=False).update(
        {"revoked": True}
    )
    db.session.commit()


def _get_jti(token: str) -> str:
    decoded = decode_token(token)
    return decoded.get("jti")
