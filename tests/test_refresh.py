from app.models.session import AuthSession
from app.models.user import User
from app.utils.otp import hash_sha256
from app.utils.passwords import hash_password


def test_refresh_token_success(client, db):
    user = User(
        username="thathsara",
        email="user@example.com",
        password_hash=hash_password("StrongPassword@123"),
        status="ACTIVE",
        email_verified=True
    )
    db.add(user)
    db.commit()

    # Login
    payload = {"email": "user@example.com", "password": "StrongPassword@123"}
    login_res = client.post("/api/v1/auth/login", json=payload).json()
    refresh_token = login_res["refresh_token"]

    # Refresh
    refresh_payload = {"refresh_token": refresh_token}
    response = client.post("/api/v1/auth/refresh", json=refresh_payload)
    assert response.status_code == 200
    
    data = response.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["refresh_token"] != refresh_token  # Must be rotated

    # Check database: old session must be marked as rotated, new session must be created
    old_hash = hash_sha256(refresh_token)
    old_session = db.query(AuthSession).filter(AuthSession.refresh_token_hash == old_hash).first()
    assert old_session.revoked_at is not None
    assert old_session.revocation_reason == "ROTATED"

    new_hash = hash_sha256(data["refresh_token"])
    new_session = db.query(AuthSession).filter(AuthSession.refresh_token_hash == new_hash).first()
    assert new_session is not None
    assert new_session.revoked_at is None

def test_refresh_token_reuse_detection(client, db):
    user = User(
        username="thathsara",
        email="user@example.com",
        password_hash=hash_password("StrongPassword@123"),
        status="ACTIVE",
        email_verified=True
    )
    db.add(user)
    db.commit()

    # Login
    payload = {"email": "user@example.com", "password": "StrongPassword@123"}
    login_res = client.post("/api/v1/auth/login", json=payload).json()
    refresh_token = login_res["refresh_token"]

    # Refresh 1: Successful rotation
    refresh_payload = {"refresh_token": refresh_token}
    res1 = client.post("/api/v1/auth/refresh", json=refresh_payload).json()
    res1["refresh_token"]

    # Create another separate active session (simulate another device login)
    from app.services.token_service import TokenService
    _, another_refresh, another_session = TokenService.create_session(db, user)

    # Refresh 2: Reuse old refresh token (simulate attacker using old token)
    res2 = client.post("/api/v1/auth/refresh", json=refresh_payload)
    assert res2.status_code == 401  # Rejected

    # Verification: all active sessions for the user must be revoked as a breach response
    db.refresh(another_session)
    assert another_session.revoked_at is not None
    assert another_session.revocation_reason == "BREACH_REVOCATION"

    # Security event recorded
    from app.models.security_event import SecurityEvent
    event = db.query(SecurityEvent).filter(SecurityEvent.event_type == "REFRESH_TOKEN_REUSE_ATTEMPT").first()
    assert event is not None
    assert event.event_status == "BREACH"
