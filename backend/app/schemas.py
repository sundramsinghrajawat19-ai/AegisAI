from pydantic import BaseModel
from typing import Optional, Literal


class SecurityEventCreate(BaseModel):
    event_type: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    severity: str
    description: Optional[str] = None
    destination_port: Optional[int] = None


class SecurityAlertUpdate(BaseModel):
    status: Literal["open", "investigating", "resolved"]

class SecurityIncidentUpdate(BaseModel):
    status: Literal["open", "investigating", "resolved"]