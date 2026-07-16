import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.config.database import Base
from app.models.user import utc_now_naive


class PasswordChangeHistory(Base):
    __tablename__ = "password_change_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    change_reason: Mapped[str] = mapped_column(String(50), nullable=False)  # FORGOT_PASSWORD_RESET or AUTHENTICATED_CHANGE
    source_ip: Mapped[str | None] = mapped_column(String(100), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    changed_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now_naive, nullable=False)
