from app.models.outbox_event import KafkaOutboxEvent
from app.models.user import User
from app.models.verification import EmailVerificationSession


def test_register_success(client, db):
    payload = {
        "username": "thathsara",
        "email": "user@example.com",
        "password": "StrongPassword@123"
    }
    response = client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == 201
    
    data = response.json()
    assert "temp_token" in data
    assert data["message"] == "Verification OTP requested"
    assert data["expires_in"] == 600

    # Verify db state
    user = db.query(User).filter(User.username == "thathsara").first()
    assert user is not None
    assert user.email == "user@example.com"
    assert user.status == "PENDING_VERIFICATION"
    assert user.email_verified is False

    # Verify verification session
    v_session = db.query(EmailVerificationSession).filter(EmailVerificationSession.user_id == user.id).first()
    assert v_session is not None
    assert v_session.email == "user@example.com"
    assert v_session.used_at is None
    assert v_session.attempts == 0

    # Verify transactional outbox events
    outbox = db.query(KafkaOutboxEvent).filter(KafkaOutboxEvent.aggregate_id == user.id).all()
    assert len(outbox) == 2
    topics = {event.topic for event in outbox}
    assert "rex.notification.auth.registration-otp.requested.v1" in topics
    assert "rex.auth.user.registered.v1" in topics

def test_register_duplicate_email(client, db):
    # Setup existing user
    payload = {
        "username": "thathsara",
        "email": "user@example.com",
        "password": "StrongPassword@123"
    }
    client.post("/api/v1/auth/register", json=payload)
    
    # Try duplicate email
    payload_dup = {
        "username": "different",
        "email": "user@example.com",
        "password": "StrongPassword@123"
    }
    response = client.post("/api/v1/auth/register", json=payload_dup)
    assert response.status_code == 400
    assert "Email already registered" in response.json()["message"]

def test_register_duplicate_username(client, db):
    payload = {
        "username": "thathsara",
        "email": "user@example.com",
        "password": "StrongPassword@123"
    }
    client.post("/api/v1/auth/register", json=payload)
    
    # Try duplicate username
    payload_dup = {
        "username": "thathsara",
        "email": "different@example.com",
        "password": "StrongPassword@123"
    }
    response = client.post("/api/v1/auth/register", json=payload_dup)
    assert response.status_code == 400
    assert "Username already taken" in response.json()["message"]

def test_register_invalid_email(client):
    payload = {
        "username": "thathsara",
        "email": "invalid-email-format",
        "password": "StrongPassword@123"
    }
    response = client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == 400
    assert "Validation failed" in response.json()["message"]

def test_register_weak_password(client):
    payload = {
        "username": "thathsara",
        "email": "user@example.com",
        "password": "weak"
    }
    response = client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == 400
    assert "Validation failed" in response.json()["message"]
