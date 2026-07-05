from app.extensions import db
from .base import utcnow
from .enums import UserStatus

class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), nullable=False)
    email = db.Column(db.String(255), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    first_name = db.Column(db.String(100))
    last_name = db.Column(db.String(100))
    phone_number = db.Column(db.String(20))
    email_verified = db.Column(db.Boolean, default=False, nullable=False)
    status = db.Column(
        db.Enum(UserStatus),
        default=UserStatus.ACTIVE,
        nullable=False,
    )
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    last_login_at = db.Column(db.DateTime(timezone=True))
    profile_picture_data = db.Column(db.Text(length=16777215)) # MEDIUMTEXT to support base64

    __table_args__ = (
        db.UniqueConstraint("email", name="uq_user_email"),
        db.UniqueConstraint("username", name="uq_user_username"),
    )
