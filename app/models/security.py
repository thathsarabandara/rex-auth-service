from app.extensions import db
from .base import utcnow
from .enums import PasswordChangeReason

class LoginAttempt(db.Model):
    __tablename__ = "login_attempts"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), nullable=False)
    attempt_count = db.Column(db.Integer, default=0, nullable=False)
    ban_until = db.Column(db.DateTime(timezone=True))
    last_attempt_at = db.Column(
        db.DateTime(timezone=True), default=utcnow, nullable=False
    )

    __table_args__ = (
        db.UniqueConstraint("email", name="uq_login_attempts"),
    )


class PasswordChangeHistory(db.Model):
    __tablename__ = "password_change_history"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    changed_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    change_reason = db.Column(db.Enum(PasswordChangeReason), nullable=False)


class PasswordResetToken(db.Model):
    __tablename__ = "password_reset_tokens"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    token_hash = db.Column(db.String(255), nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    used_at = db.Column(db.DateTime(timezone=True))
