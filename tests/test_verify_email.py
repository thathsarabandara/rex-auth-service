from datetime import timedelta

from app.models.user import User
from app.models.verification import EmailVerificationSession
from app.utils.dates import utc_now


def test_verify_email_success(client, db):
    # 1. Register first
    payload = {
        "username": "thathsara",
        "email": "user@example.com",
        "password": "StrongPassword@123"
    }
    reg_res = client.post("/api/v1/auth/register", json=payload).json()
    temp_token = reg_res["temp_token"]

    # Locate generated OTP in DB (we don't return raw OTP)
    v_session = db.query(EmailVerificationSession).first()
    assert v_session is not None
    # We must mock or guess the OTP code, or we can look up the outbox event payload!
    # Yes, we store raw OTP in the outbox event! Let's read it from the outbox table.
    from app.models.outbox_event import KafkaOutboxEvent
    event = db.query(KafkaOutboxEvent).filter(KafkaOutboxEvent.topic == "rex.notification.auth.registration-otp.requested.v1").first()
    otp_code = event.payload["otp"]

    # 2. Verify Email
    verify_payload = {
        "email": "user@example.com",
        "otp": otp_code,
        "temp_token": temp_token
    }
    response = client.post("/api/v1/auth/verify-email", json=verify_payload)
    assert response.status_code == 200
    
    data = response.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["token_type"] == "Bearer"
    assert data["user_id"] == v_session.user_id

    # Check status changed to ACTIVE in DB
    user = db.query(User).filter(User.id == v_session.user_id).first()
    assert user.status == "ACTIVE"
    assert user.email_verified is True

    # Check session marked as used
    db.refresh(v_session)
    assert v_session.used_at is not None

def test_verify_email_invalid_otp(client, db):
    payload = {
        "username": "thathsara",
        "email": "user@example.com",
        "password": "StrongPassword@123"
    }
    reg_res = client.post("/api/v1/auth/register", json=payload).json()
    temp_token = reg_res["temp_token"]

    verify_payload = {
        "email": "user@example.com",
        "otp": "000000",  # wrong OTP
        "temp_token": temp_token
    }
    response = client.post("/api/v1/auth/verify-email", json=verify_payload)
    assert response.status_code == 400
    assert "Invalid OTP code" in response.json()["message"]

    # Verify attempts incremented
    v_session = db.query(EmailVerificationSession).first()
    assert v_session.attempts == 1

def test_verify_email_too_many_attempts(client, db):
    payload = {
        "username": "thathsara",
        "email": "user@example.com",
        "password": "StrongPassword@123"
    }
    reg_res = client.post("/api/v1/auth/register", json=payload).json()
    temp_token = reg_res["temp_token"]

    # Invalidate session by manually forcing attempts to max_attempts in DB
    v_session = db.query(EmailVerificationSession).first()
    v_session.attempts = 5
    db.commit()

    verify_payload = {
        "email": "user@example.com",
        "otp": "000000",
        "temp_token": temp_token
    }
    response = client.post("/api/v1/auth/verify-email", json=verify_payload)
    assert response.status_code == 400
    assert "Too many failed verification attempts" in response.json()["message"]

def test_resend_otp_cooldown(client, db):
    payload = {
        "username": "thathsara",
        "email": "user@example.com",
        "password": "StrongPassword@123"
    }
    reg_res = client.post("/api/v1/auth/register", json=payload).json()
    temp_token = reg_res["temp_token"]

    # Attempt immediate resend (cooldown is 60s, so it should trigger a 429)
    resend_payload = {
        "email": "user@example.com",
        "temp_token": temp_token
    }
    response = client.post("/api/v1/auth/resend-otp", json=resend_payload)
    assert response.status_code == 429
    assert "Please wait" in response.json()["message"]

def test_resend_otp_success(client, db):
    payload = {
        "username": "thathsara",
        "email": "user@example.com",
        "password": "StrongPassword@123"
    }
    reg_res = client.post("/api/v1/auth/register", json=payload).json()
    temp_token = reg_res["temp_token"]

    # Manually backdate the first session creation date in the database to bypass cooldown
    v_session = db.query(EmailVerificationSession).first()
    v_session.created_at = utc_now() - timedelta(seconds=65)
    db.commit()

    resend_payload = {
        "email": "user@example.com",
        "temp_token": temp_token
    }
    response = client.post("/api/v1/auth/resend-otp", json=resend_payload)
    assert response.status_code == 200
    
    data = response.json()
    assert "temp_token" in data
    assert data["message"] == "A new verification OTP has been requested"
    
    # Old verification session should be marked as used
    db.refresh(v_session)
    assert v_session.used_at is not None

    # A new verification session should be created
    sessions = db.query(EmailVerificationSession).all()
    assert len(sessions) == 2
