
from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    ForeignKey,
    func
)

from app.database import Base


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    event_type = Column(String(100), nullable=False)
    source_ip = Column(String(45), nullable=True)
    destination_ip = Column(String(45), nullable=True)
    destination_port = Column(Integer, nullable=True)
    severity = Column(String(20), nullable=False)
    description = Column(Text, nullable=True)

    timestamp = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )


class SecurityIncident(Base):
    __tablename__ = "security_incidents"

    id = Column(Integer, primary_key=True, index=True)
    source_ip = Column(String(45), nullable=False)
    title = Column(String(200), nullable=False)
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


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)

    incident_id = Column(
        Integer,
        ForeignKey("security_incidents.id"),
        nullable=True
    )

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


class ResponseRecommendation(Base):
    __tablename__ = "response_recommendations"

    id = Column(Integer, primary_key=True, index=True)

    incident_id = Column(
        Integer,
        ForeignKey("security_incidents.id"),
        nullable=False
    )

    recommendation = Column(Text, nullable=False)

    priority = Column(
        String(20),
        nullable=False,
        default="medium"
    )

    status = Column(
        String(30),
        nullable=False,
        default="pending"
    )

    analyst_note = Column(Text, nullable=True)

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )

    reviewed_at = Column(
        DateTime(timezone=True),
        nullable=True
    )
