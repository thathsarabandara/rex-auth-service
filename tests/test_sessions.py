from app.models.session import AuthSession
from app.models.user import User
from app.utils.passwords import hash_password


def test_list_active_sessions(client, db):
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
    headers = {"Authorization": f"Bearer {access_token}"}

    response = client.get("/api/v1/sessions", headers=headers)
    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["user_id"] == user.id

def test_revoke_session_success(client, db):
    user = User(
        username="thathsara",
        email="user@example.com",
        password_hash=hash_password("StrongPassword@123"),
        status="ACTIVE",
        email_verified=True
    )
    db.add(user)
    db.commit()

    # Create two sessions by logging in twice (or manual DB inserts)
    login_res1 = client.post("/api/v1/auth/login", json={"email": "user@example.com", "password": "StrongPassword@123"}).json()
    client.post("/api/v1/auth/login", json={"email": "user@example.com", "password": "StrongPassword@123"}).json()
    
    access_token1 = login_res1["access_token"]
    headers1 = {"Authorization": f"Bearer {access_token1}"}

    # Get all active sessions
    active_sessions = client.get("/api/v1/sessions", headers=headers1).json()
    assert len(active_sessions) == 2

    # Revoke session 2
    active_sessions[1]["id"] if active_sessions[0]["access_expires_at"] > active_sessions[1]["access_expires_at"] else active_sessions[0]["id"]
    # Wait, let's just pick one session ID
    session_id_to_revoke = active_sessions[0]["id"]
    
    response = client.delete(f"/api/v1/sessions/{session_id_to_revoke}", headers=headers1)
    assert response.status_code == 200
    assert response.json()["message"] == "Session has been successfully revoked"

    # Verify session is marked revoked in DB
    session_obj = db.query(AuthSession).filter(AuthSession.id == session_id_to_revoke).first()
    assert session_obj.revoked_at is not None
    assert session_obj.revocation_reason == "USER_REVOKED"

def test_revoke_other_user_session_denied(client, db):
    user1 = User(
        username="thathsara",
        email="user1@example.com",
        password_hash=hash_password("StrongPassword@123"),
        status="ACTIVE",
        email_verified=True
    )
    user2 = User(
        username="other_user",
        email="user2@example.com",
        password_hash=hash_password("StrongPassword@123"),
        status="ACTIVE",
        email_verified=True
    )
    db.add(user1)
    db.add(user2)
    db.commit()

    # Log user 1 in
    login_res1 = client.post("/api/v1/auth/login", json={"email": "user1@example.com", "password": "StrongPassword@123"}).json()
    access_token1 = login_res1["access_token"]
    headers1 = {"Authorization": f"Bearer {access_token1}"}

    # Log user 2 in to create a session
    client.post("/api/v1/auth/login", json={"email": "user2@example.com", "password": "StrongPassword@123"}).json()
    
    # Locate user 2 session ID in DB
    user2_session = db.query(AuthSession).filter(AuthSession.user_id == user2.id).first()
    assert user2_session is not None

    # User 1 attempts to delete User 2's session
    response = client.delete(f"/api/v1/sessions/{user2_session.id}", headers=headers1)
    # Should fail as session doesn't belong to current user (or 404 since we query by session_id and user_id)
    assert response.status_code == 404
