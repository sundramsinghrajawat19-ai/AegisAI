
from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy.orm import Session
from app.detection import detect_brute_force, detect_port_scan, correlate_alerts
from app.models import SecurityEvent, SecurityAlert, SecurityIncident

from app.database import Base, engine
from app.models import SecurityEvent, SecurityAlert
from app.schemas import SecurityAlertUpdate
from app.schemas import SecurityEventCreate, SecurityAlertUpdate, SecurityIncidentUpdate
from app.dependencies import get_db
from app.investigation import investigate_incident
from app.ai_investigator import generate_ai_investigation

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
    destination_port=event.destination_port,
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
            "destination_port": new_event.destination_port,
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

@app.get("/api/detect/brute-force/{source_ip}")
def check_brute_force(
    source_ip: str,
    db: Session = Depends(get_db)
):
    result = detect_brute_force(db, source_ip)

    return result
@app.get("/api/detect/port-scan/{source_ip}")
def check_port_scan(source_ip: str, db: Session = Depends(get_db)):
    result = detect_port_scan(db, source_ip)
    return result

@app.get("/api/alerts")
def get_alerts(db: Session = Depends(get_db)):

    alerts = db.query(SecurityAlert).order_by(
        SecurityAlert.timestamp.desc()
    ).all()

    return {
        "total": len(alerts),
        "alerts": [
            {
                "id": alert.id,
                "alert_type": alert.alert_type,
                "source_ip": alert.source_ip,
                "severity": alert.severity,
                "description": alert.description,
                "status": alert.status,
                "timestamp": alert.timestamp
            }
            for alert in alerts
        ]
    }


@app.patch("/api/alerts/{alert_id}")
def update_alert_status(
    alert_id: int,
    update: SecurityAlertUpdate,
    db: Session = Depends(get_db)
):

    alert = db.query(SecurityAlert).filter(
        SecurityAlert.id == alert_id
    ).first()

    if not alert:
        raise HTTPException(
            status_code=404,
            detail="Alert not found"
    )

    alert.status = update.status

    db.commit()
    db.refresh(alert)

    return {
        "message": "Alert status updated successfully",
        "alert": {
            "id": alert.id,
            "alert_type": alert.alert_type,
            "source_ip": alert.source_ip,
            "severity": alert.severity,
            "status": alert.status
        }
    }

@app.get("/api/incidents/correlate/{source_ip}")
def check_alert_correlation(
    source_ip: str,
    db: Session = Depends(get_db)
):
    result = correlate_alerts(db, source_ip)
    return result

@app.get("/api/incidents")
def get_incidents(db: Session = Depends(get_db)):

    incidents = db.query(SecurityIncident).order_by(
        SecurityIncident.timestamp.desc()
    ).all()

    return {
        "total": len(incidents),
        "incidents": [
            {
                "id": incident.id,
                "source_ip": incident.source_ip,
                "title": incident.title,
                "severity": incident.severity,
                "description": incident.description,
                "status": incident.status,
                "timestamp": incident.timestamp
            }
            for incident in incidents
        ]
    }

@app.get("/api/incidents/{incident_id}")
def get_incident_details(
    incident_id: int,
    db: Session = Depends(get_db)
):
    incident = db.query(SecurityIncident).filter(
        SecurityIncident.id == incident_id
    ).first()

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    return {
        "id": incident.id,
        "source_ip": incident.source_ip,
        "title": incident.title,
        "severity": incident.severity,
        "description": incident.description,
        "status": incident.status,
        "timestamp": incident.timestamp
    }

@app.patch("/api/incidents/{incident_id}")
def update_incident_status(
    incident_id: int,
    incident_update: SecurityIncidentUpdate,
    db: Session = Depends(get_db)
):
    incident = db.query(SecurityIncident).filter(
        SecurityIncident.id == incident_id
    ).first()

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    incident.status = incident_update.status

    db.commit()
    db.refresh(incident)

    return {
        "message": "Incident status updated successfully",
        "incident_id": incident.id,
        "status": incident.status
    }

@app.get("/api/incidents/{incident_id}/alerts")
def get_incident_alerts(
    incident_id: int,
    db: Session = Depends(get_db)
):
    incident = db.query(SecurityIncident).filter(
        SecurityIncident.id == incident_id
    ).first()

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    alerts = db.query(SecurityAlert).filter(
        SecurityAlert.incident_id == incident_id
    ).all()

    return {
        "incident_id": incident_id,
        "total_alerts": len(alerts),
        "alerts": [
            {
                "id": alert.id,
                "alert_type": alert.alert_type,
                "source_ip": alert.source_ip,
                "severity": alert.severity,
                "description": alert.description,
                "status": alert.status,
                "timestamp": alert.timestamp
            }
            for alert in alerts
        ]
    }

@app.get("/api/incidents/{incident_id}/timeline")
def get_incident_timeline(
    incident_id: int,
    db: Session = Depends(get_db)
):
    incident = db.query(SecurityIncident).filter(
        SecurityIncident.id == incident_id
    ).first()

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    events = db.query(SecurityEvent).filter(
        SecurityEvent.source_ip == incident.source_ip
    ).order_by(
        SecurityEvent.timestamp.asc()
    ).all()

    return {
        "incident_id": incident_id,
        "source_ip": incident.source_ip,
        "total_events": len(events),
        "timeline": [
            {
                "event_id": event.id,
                "event_type": event.event_type,
                "source_ip": event.source_ip,
                "destination_ip": event.destination_ip,
                "destination_port": event.destination_port,
                "severity": event.severity,
                "description": event.description,
                "timestamp": event.timestamp
            }
            for event in events
        ]
    }

@app.get("/api/incidents/{incident_id}/investigate")
def investigate_incident_api(
    incident_id: int,
    db: Session = Depends(get_db)
):
    result = investigate_incident(db, incident_id)

    if not result:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    return result


@app.get("/api/incidents/{incident_id}/ai-investigate")
def ai_investigate_incident(
    incident_id: int,
    db: Session = Depends(get_db)
):
    investigation = investigate_incident(db, incident_id)

    if not investigation:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    try:
        ai_result = generate_ai_investigation(investigation)

    except Exception as e:
        print("Gemini AI Error:", repr(e))

        raise HTTPException(
            status_code=502,
            detail=f"Gemini AI Error: {repr(e)}"
        )

    return {
        **investigation,
        **ai_result
    }
