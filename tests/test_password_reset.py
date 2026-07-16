from app.models.password_change import PasswordChangeHistory
from app.models.password_reset import PasswordResetToken
from app.models.session import AuthSession
from app.models.user import User
from app.utils.passwords import hash_password, verify_password


def test_forgot_password_success(client, db):
    user = User(
        username="thathsara",
        email="user@example.com",
        password_hash=hash_password("StrongPassword@123"),
        status="ACTIVE",
        email_verified=True
    )
    db.add(user)
    db.commit()

    payload = {"email": "user@example.com"}
    response = client.post("/api/v1/password/forgot", json=payload)
    assert response.status_code == 200
    assert response.json()["message"] == "If the account exists, a password reset link has been requested"

    # Verify reset token exists in DB
    reset_token = db.query(PasswordResetToken).filter(PasswordResetToken.user_id == user.id).first()
    assert reset_token is not None
    assert reset_token.used_at is None

def test_validate_reset_token(client, db):
    user = User(
        username="thathsara",
        email="user@example.com",
        password_hash=hash_password("StrongPassword@123"),
        status="ACTIVE",
        email_verified=True
    )
    db.add(user)
    db.commit()

    # Generate token
    client.post("/api/v1/password/forgot", json={"email": "user@example.com"})
    
    from app.models.outbox_event import KafkaOutboxEvent
    event = db.query(KafkaOutboxEvent).filter(KafkaOutboxEvent.topic == "rex.notification.auth.password-reset.requested.v1").first()
    raw_token = event.payload["token"]

    # Validate
    val_payload = {"reset_token": raw_token}
    response = client.post("/api/v1/password/reset-token/validate", json=val_payload)
    assert response.status_code == 200
    assert response.json()["valid"] is True
    assert response.json()["expires_in"] > 0

def test_reset_password_success(client, db):
    user = User(
        username="thathsara",
        email="user@example.com",
        password_hash=hash_password("StrongPassword@123"),
        status="ACTIVE",
        email_verified=True
    )
    db.add(user)
    db.commit()

    # Log user in to create a session
    login_res = client.post("/api/v1/auth/login", json={"email": "user@example.com", "password": "StrongPassword@123"}).json()
    login_res["refresh_token"]

    # Get reset token
    client.post("/api/v1/password/forgot", json={"email": "user@example.com"})
    from app.models.outbox_event import KafkaOutboxEvent
    event = db.query(KafkaOutboxEvent).filter(KafkaOutboxEvent.topic == "rex.notification.auth.password-reset.requested.v1").first()
    raw_token = event.payload["token"]

    # Reset
    reset_payload = {
        "reset_token": raw_token,
        "new_password": "NewStrongPassword@456",
        "confirm_password": "NewStrongPassword@456"
    }
    response = client.post("/api/v1/password/reset", json=reset_payload)
    assert response.status_code == 200
    assert response.json()["message"] == "Password has been reset successfully"

    # Verify password hash updated
    db.refresh(user)
    assert verify_password(user.password_hash, "NewStrongPassword@456") is True

    # Verify reset token is used
    token_obj = db.query(PasswordResetToken).first()
    assert token_obj.used_at is not None

    # Verify all user sessions are revoked
    sessions = db.query(AuthSession).filter(AuthSession.user_id == user.id).all()
    for s in sessions:
        assert s.revoked_at is not None

    # Verify password change history recorded
    history = db.query(PasswordChangeHistory).filter(PasswordChangeHistory.user_id == user.id).first()
    assert history.change_reason == "FORGOT_PASSWORD_RESET"

def test_change_password_success(client, db):
    user = User(
        username="thathsara",
        email="user@example.com",
        password_hash=hash_password("StrongPassword@123"),
        status="ACTIVE",
        email_verified=True
    )
    db.add(user)
    db.commit()

    # Log in
    login_res = client.post("/api/v1/auth/login", json={"email": "user@example.com", "password": "StrongPassword@123"}).json()
    access_token = login_res["access_token"]

    # Change password
    headers = {"Authorization": f"Bearer {access_token}"}
    payload = {
        "current_password": "StrongPassword@123",
        "new_password": "NewStrongPassword@456",
        "confirm_password": "NewStrongPassword@456"
    }
    response = client.post("/api/v1/password/change", json=payload, headers=headers)
    assert response.status_code == 200
    assert response.json()["message"] == "Password changed successfully"

    # Verify database
    db.refresh(user)
    assert verify_password(user.password_hash, "NewStrongPassword@456") is True

    history = db.query(PasswordChangeHistory).filter(PasswordChangeHistory.user_id == user.id).all()
    reasons = {h.change_reason for h in history}
    assert "AUTHENTICATED_CHANGE" in reasons
