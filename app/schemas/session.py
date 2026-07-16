from datetime import datetime
from typing import Optional

from pydantic import BaseModel


class SessionResponse(BaseModel):
    id: str
    user_id: str
    device_name: Optional[str] = None
    user_agent: Optional[str] = None
    ip_address: Optional[str] = None
    created_at: datetime
    last_activity_at: datetime
    access_expires_at: datetime
    refresh_expires_at: datetime
    revoked_at: Optional[datetime] = None
    revocation_reason: Optional[str] = None

    model_config = {
        "from_attributes": True
    }
