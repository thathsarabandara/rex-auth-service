from datetime import timedelta

from app.models.login_attempt import LoginAttempt
from app.models.outbox_event import KafkaOutboxEvent
from app.models.user import User
from app.utils.dates import utc_now
from app.utils.passwords import hash_password


def test_login_success(client, db):
    # Setup verified active user
    user = User(
        username="thathsara",
        email="user@example.com",
        password_hash=hash_password("StrongPassword@123"),
        status="ACTIVE",
        email_verified=True
    )
    db.add(user)
    db.commit()

    payload = {
        "email": "user@example.com",
        "password": "StrongPassword@123"
    }
    response = client.post("/api/v1/auth/login", json=payload)
    assert response.status_code == 200
    
    data = response.json()
    assert "access_token" in data
    assert "refresh_token" in data

    # Check login attempt recorded as successful
    attempts = db.query(LoginAttempt).filter(LoginAttempt.user_id == user.id).all()
    assert len(attempts) == 1
    assert attempts[0].successful is True

def test_login_unverified_user(client, db):
    # Setup pending verification user
    user = User(
        username="thathsara",
        email="user@example.com",
        password_hash=hash_password("StrongPassword@123"),
        status="PENDING_VERIFICATION",
        email_verified=False
    )
    db.add(user)
    db.commit()

    payload = {
        "email": "user@example.com",
        "password": "StrongPassword@123"
    }
    response = client.post("/api/v1/auth/login", json=payload)
    assert response.status_code == 401
    assert "Invalid credentials or account temporarily unavailable" in response.json()["message"]

def test_login_failed_lockouts(client, db):
    # Setup user
    user = User(
        username="thathsara",
        email="user@example.com",
        password_hash=hash_password("StrongPassword@123"),
        status="ACTIVE",
        email_verified=True
    )
    db.add(user)
    db.commit()

    payload = {
        "email": "user@example.com",
        "password": "WrongPassword@123"
    }

    # 1. First failure
    res = client.post("/api/v1/auth/login", json=payload)
    assert res.status_code == 401
    db.refresh(user)
    assert user.failed_login_count == 1
    assert user.status == "ACTIVE"

    # 2. Second failure
    res = client.post("/api/v1/auth/login", json=payload)
    assert res.status_code == 401
    db.refresh(user)
    assert user.failed_login_count == 2
    assert user.status == "ACTIVE"

    # 3. Third failure -> 1 hour lockout
    res = client.post("/api/v1/auth/login", json=payload)
    assert res.status_code == 401
    db.refresh(user)
    assert user.failed_login_count == 3
    assert user.status == "TEMPORARILY_LOCKED"
    assert user.locked_until is not None
    assert user.lockout_stage == 1

    # Verify outbox has account locked event
    lock_event = db.query(KafkaOutboxEvent).filter(KafkaOutboxEvent.topic == "rex.notification.auth.account-locked.requested.v1").first()
    assert lock_event is not None
    assert "Locked for 1 hour" in lock_event.payload["reason"]

    # 4. Try logging in during active lockout
    res = client.post("/api/v1/auth/login", json=payload)
    assert res.status_code == 401
    assert "Invalid credentials" in res.json()["message"]

    # 5. Fast forward lockout
    user.locked_until = utc_now() - timedelta(seconds=1)
    db.commit()

    # 6. Fourth failure -> 6 hours lockout
    res = client.post("/api/v1/auth/login", json=payload)
    assert res.status_code == 401
    db.refresh(user)
    assert user.failed_login_count == 4
    assert user.status == "TEMPORARILY_LOCKED"
    assert user.lockout_stage == 2

    # 7. Fast forward again and trigger suspicious attempts (6+)
    user.locked_until = utc_now() - timedelta(seconds=1)
    user.failed_login_count = 5
    db.commit()

    res = client.post("/api/v1/auth/login", json=payload)
    assert res.status_code == 401
    db.refresh(user)
    assert user.failed_login_count == 6
    assert user.status == "TEMPORARILY_LOCKED"
    
    # Verify suspicious login attempts event in security events
    from app.models.security_event import SecurityEvent
    se = db.query(SecurityEvent).filter(SecurityEvent.event_type == "SUSPICIOUS_LOGIN_ATTEMPTS").first()
    assert se is not None
    assert se.event_status == "REQUIRE_PASSWORD_RESET"
