from datetime import datetime
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field


class MessageResponse(BaseModel):
    message: str

class SecurityEventResponse(BaseModel):
    id: str
    event_type: str
    event_status: str
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = Field(None, validation_alias="event_metadata")
    created_at: datetime

    model_config = {
        "from_attributes": True
    }

