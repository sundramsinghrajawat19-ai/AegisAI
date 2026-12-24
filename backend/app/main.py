
from fastapi import FastAPI, Depends
from sqlalchemy.orm import Session

from app.database import Base, engine
from app.models import SecurityEvent
from app.schemas import SecurityEventCreate
from app.dependencies import get_db

app = FastAPI(
    title="AegisAI",
    description="AI-powered Cybersecurity Monitoring and Investigation Platform",
    version="1.0.0"
)


@app.get("/")
def home():
    return {
        "message": "Welcome to AegisAI",
        "status": "running"
    }


@app.get("/api/health")
def health():
    return {
        "status": "healthy",
        "service": "AegisAI Backend"
    }


@app.post("/api/events")
def create_event(
    event: SecurityEventCreate,
    db: Session = Depends(get_db)
):
    
    new_event = SecurityEvent(
        event_type=event.event_type,
        source_ip=event.source_ip,
        destination_ip=event.destination_ip,
        severity=event.severity,
        description=event.description
    )

    db.add(new_event)
    db.commit()
    db.refresh(new_event)

    return {
        "message": "Security event saved successfully",
        "event": {
            "id": new_event.id,
            "event_type": new_event.event_type,
            "source_ip": new_event.source_ip,
            "destination_ip": new_event.destination_ip,
            "severity": new_event.severity,
            "description": new_event.description,
            "timestamp": new_event.timestamp
        }
    }

@app.get("/api/events")
def get_events(db: Session = Depends(get_db)):
    events = db.query(SecurityEvent).order_by(
        SecurityEvent.timestamp.desc()
    ).all()

    return {
        "total": len(events),
        "events": [
            {
                "id": event.id,
                "event_type": event.event_type,
                "source_ip": event.source_ip,
                "destination_ip": event.destination_ip,
                "severity": event.severity,
                "description": event.description,
                "timestamp": event.timestamp
            }
            for event in events
        ]
    }

