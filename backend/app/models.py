
from sqlalchemy import Column, Integer, String, Text, DateTime, func

from app.database import Base


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)

    event_type = Column(String(100), nullable=False)

    source_ip = Column(String(45), nullable=True)

    destination_ip = Column(String(45), nullable=True)

    severity = Column(String(20), nullable=False)

    description = Column(Text, nullable=True)

    timestamp = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )

class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)

    alert_type = Column(String(100), nullable=False)

    source_ip = Column(String(45), nullable=True)

    severity = Column(String(20), nullable=False)

    description = Column(Text, nullable=False)

    status = Column(
        String(30),
        nullable=False,
        default="open"
    )

    timestamp = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )
