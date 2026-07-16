import io

from app.models.user import User
from app.models.user_profile import UserProfile
from app.utils.passwords import hash_password


def test_get_profile_success(client, db):
    user = User(
        username="thathsara",
        email="user@example.com",
        password_hash=hash_password("StrongPassword@123"),
        status="ACTIVE",
        email_verified=True
    )
    db.add(user)
    db.flush()
    profile = UserProfile(
        user_id=user.id,
        first_name="A. A. S. T.",
        last_name="Bandara",
        language="en",
        timezone="Asia/Colombo"
    )
    db.add(profile)
    db.commit()

    # Log in to get token
    login_res = client.post("/api/v1/auth/login", json={"email": "user@example.com", "password": "StrongPassword@123"}).json()
    access_token = login_res["access_token"]

    headers = {"Authorization": f"Bearer {access_token}"}
    response = client.get("/api/v1/profile/me", headers=headers)
    assert response.status_code == 200
    
    data = response.json()
    assert data["username"] == "thathsara"
    assert data["email"] == "user@example.com"
    assert data["first_name"] == "A. A. S. T."
    assert data["last_name"] == "Bandara"
    assert data["timezone"] == "Asia/Colombo"

def test_update_profile_success(client, db):
    user = User(
        username="thathsara",
        email="user@example.com",
        password_hash=hash_password("StrongPassword@123"),
        status="ACTIVE",
        email_verified=True
    )
    db.add(user)
    db.flush()
    profile = UserProfile(user_id=user.id)
    db.add(profile)
    db.commit()

    login_res = client.post("/api/v1/auth/login", json={"email": "user@example.com", "password": "StrongPassword@123"}).json()
    access_token = login_res["access_token"]

    headers = {"Authorization": f"Bearer {access_token}"}
    payload = {
        "username": "thathsara_new",
        "first_name": "NewFirst",
        "last_name": "NewLast",
        "phone_number": "+94771234567"
    }
    response = client.patch("/api/v1/profile/me", json=payload, headers=headers)
    assert response.status_code == 200
    
    data = response.json()
    assert data["username"] == "thathsara_new"
    assert data["first_name"] == "NewFirst"
    assert data["phone_number"] == "+94771234567"

    # Verify updates in database
    db.refresh(user)
    db.refresh(profile)
    assert user.username == "thathsara_new"
    assert profile.first_name == "NewFirst"

def test_update_profile_username_taken(client, db):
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

    login_res = client.post("/api/v1/auth/login", json={"email": "user1@example.com", "password": "StrongPassword@123"}).json()
    access_token = login_res["access_token"]

    headers = {"Authorization": f"Bearer {access_token}"}
    payload = {
        "username": "other_user"  # Taken by user2
    }
    response = client.patch("/api/v1/profile/me", json=payload, headers=headers)
    assert response.status_code == 400
    assert "Username is already taken" in response.json()["message"]

def test_profile_picture_upload_and_delete(client, db):
    user = User(
        username="thathsara",
        email="user@example.com",
        password_hash=hash_password("StrongPassword@123"),
        status="ACTIVE",
        email_verified=True
    )
    db.add(user)
    db.flush()
    profile = UserProfile(user_id=user.id)
    db.add(profile)
    db.commit()

    login_res = client.post("/api/v1/auth/login", json={"email": "user@example.com", "password": "StrongPassword@123"}).json()
    access_token = login_res["access_token"]
    headers = {"Authorization": f"Bearer {access_token}"}

    # Generate small dummy PNG in bytes to pass Pillow verification
    from PIL import Image
    im = Image.new("RGBA", (100, 100), (255, 0, 0, 0))
    img_byte_arr = io.BytesIO()
    im.save(img_byte_arr, format="PNG")
    img_byte_arr.seek(0)
    
    files = {"file": ("test_avatar.png", img_byte_arr, "image/png")}

    # Upload
    response = client.post("/api/v1/profile/me/picture", files=files, headers=headers)
    assert response.status_code == 200
    assert response.json()["profile_picture_url"] == "https://storage.example/avatar.webp"

    db.refresh(profile)
    assert profile.profile_picture_object_key == f"profiles/{user.id}/avatar.webp"
    assert profile.profile_picture_mime_type == "image/webp"

    # Delete
    del_res = client.delete("/api/v1/profile/me/picture", headers=headers)
    assert del_res.status_code == 200
    assert del_res.json()["profile_picture_url"] is None

    db.refresh(profile)
    assert profile.profile_picture_object_key is None
    assert profile.profile_picture_url is None
