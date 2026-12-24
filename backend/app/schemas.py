from pydantic import BaseModel
from typing import Optional


class SecurityEventCreate(BaseModel):
    event_type: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    severity: str
    description: Optional[str] = None