from datetime import datetime, timezone
from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy.orm import Session
from app.dependencies import get_db
from app.models import (
    SecurityEvent,
    SecurityAlert,
    SecurityIncident,
    ResponseRecommendation
)
from app.schemas import (
    SecurityEventCreate,
    SecurityAlertUpdate,
    SecurityIncidentUpdate,
    ResponseRecommendationCreate,
    ResponseRecommendationReview
)
from app.detection import (
    detect_brute_force,
    detect_port_scan,
    correlate_alerts
)
from app.investigation import investigate_incident
from app.ai_investigator import (
    generate_ai_investigation,
    generate_ai_recommendations
)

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


# SECURITY EVENTS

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
                "destination_port": event.destination_port,
                "severity": event.severity,
                "description": event.description,
                "timestamp": event.timestamp
            }
            for event in events
        ]
    }


# THREAT DETECTION

@app.get("/api/detect/brute-force/{source_ip}")
def check_brute_force(
    source_ip: str,
    db: Session = Depends(get_db)
):
    return detect_brute_force(db, source_ip)


@app.get("/api/detect/port-scan/{source_ip}")
def check_port_scan(
    source_ip: str,
    db: Session = Depends(get_db)
):
    return detect_port_scan(db, source_ip)


# SECURITY ALERTS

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


# INCIDENT MANAGEMENT

@app.get("/api/incidents/correlate/{source_ip}")
def check_alert_correlation(
    source_ip: str,
    db: Session = Depends(get_db)
):
    return correlate_alerts(db, source_ip)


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


# INCIDENT TIMELINE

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


# RULE-BASED INVESTIGATION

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


# GEMINI AI INVESTIGATION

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


# RESPONSE RECOMMENDATION MANAGEMENT

def format_recommendation(recommendation):
    return {
        "id": recommendation.id,
        "incident_id": recommendation.incident_id,
        "recommendation": recommendation.recommendation,
        "priority": recommendation.priority,
        "status": recommendation.status,
        "analyst_note": recommendation.analyst_note,
        "created_at": recommendation.created_at,
        "reviewed_at": recommendation.reviewed_at
    }


@app.post("/api/incidents/{incident_id}/recommendations")
def create_recommendation(
    incident_id: int,
    recommendation_data: ResponseRecommendationCreate,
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

    new_recommendation = ResponseRecommendation(
        incident_id=incident_id,
        recommendation=recommendation_data.recommendation,
        priority=recommendation_data.priority,
        status="pending"
    )

    db.add(new_recommendation)
    db.commit()
    db.refresh(new_recommendation)

    return {
        "message": "Response recommendation created successfully",
        "recommendation": format_recommendation(new_recommendation)
    }


@app.get("/api/incidents/{incident_id}/recommendations")
def get_incident_recommendations(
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

    recommendations = db.query(ResponseRecommendation).filter(
        ResponseRecommendation.incident_id == incident_id
    ).order_by(
        ResponseRecommendation.created_at.desc()
    ).all()

    return {
        "incident_id": incident_id,
        "total_recommendations": len(recommendations),
        "recommendations": [
            format_recommendation(item)
            for item in recommendations
        ]
    }


@app.patch("/api/recommendations/{recommendation_id}/review")
def review_recommendation(
    recommendation_id: int,
    review: ResponseRecommendationReview,
    db: Session = Depends(get_db)
):
    recommendation = db.query(ResponseRecommendation).filter(
        ResponseRecommendation.id == recommendation_id
    ).first()

    if not recommendation:
        raise HTTPException(
            status_code=404,
            detail="Recommendation not found"
        )

    if recommendation.status != "pending":
        raise HTTPException(
            status_code=409,
            detail="This recommendation has already been reviewed"
        )

    recommendation.status = review.status
    recommendation.analyst_note = review.analyst_note
    recommendation.reviewed_at = datetime.now(timezone.utc)

    db.commit()
    db.refresh(recommendation)

    return {
        "message": "Recommendation reviewed successfully",
        "recommendation": format_recommendation(recommendation)
    }


@app.get("/api/recommendations/{recommendation_id}")
def get_recommendation_details(
    recommendation_id: int,
    db: Session = Depends(get_db)
):
    recommendation = db.query(ResponseRecommendation).filter(
        ResponseRecommendation.id == recommendation_id
    ).first()

    if not recommendation:
        raise HTTPException(
            status_code=404,
            detail="Recommendation not found"
        )

    return format_recommendation(recommendation)

# AI-POWERED RESPONSE RECOMMENDATION GENERATION


@app.post("/api/incidents/{incident_id}/generate-recommendations")
def generate_incident_recommendations(
    incident_id: int,
    db: Session = Depends(get_db)
):
    # Step 1: Check whether the incident exists
    incident = db.query(SecurityIncident).filter(
        SecurityIncident.id == incident_id
    ).first()

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    # Step 2: Generate rule-based investigation findings
    investigation = investigate_incident(db, incident_id)

    if not investigation:
        raise HTTPException(
            status_code=404,
            detail="Incident investigation not found"
        )

    # Step 3: Ask Gemini to generate recommendations
    try:
        ai_result = generate_ai_recommendations(investigation)

    except Exception as e:
        print("AI Recommendation Error:", repr(e))

        raise HTTPException(
            status_code=502,
            detail=f"AI Recommendation Error: {str(e)}"
        )

    # Step 4: Retrieve existing recommendations
    existing_records = db.query(ResponseRecommendation).filter(
        ResponseRecommendation.incident_id == incident_id
    ).all()

    existing_texts = set()

    for record in existing_records:
        existing_text = record.recommendation.split(
            "\nReason:", 1
        )[0]

        normalized_text = " ".join(
            existing_text.casefold().split()
        )

        existing_texts.add(normalized_text)

    # Step 5: Save only new recommendations
    saved_recommendations = []
    skipped_recommendations = 0

    try:
        for item in ai_result["recommendations"]:

            recommendation_text = item["recommendation"].strip()

            normalized_text = " ".join(
                recommendation_text.casefold().split()
            )

            # Skip duplicate recommendations
            if normalized_text in existing_texts:
                skipped_recommendations += 1
                continue

            recommendation_with_reason = (
                recommendation_text
                + "\nReason: "
                + item["reason"]
            )

            new_recommendation = ResponseRecommendation(
                incident_id=incident_id,
                recommendation=recommendation_with_reason,
                priority=item["priority"],
                status="pending"
            )

            db.add(new_recommendation)
            db.flush()

            saved_recommendations.append(
                format_recommendation(new_recommendation)
            )

            # Prevent duplicates within the same AI response
            existing_texts.add(normalized_text)

        db.commit()

    except Exception as e:
        db.rollback()

        print("Database Recommendation Error:", repr(e))

        raise HTTPException(
            status_code=500,
            detail="Failed to save AI recommendations"
        )

    return {
        "message": "AI recommendations processed successfully",
        "incident_id": incident_id,
        "generated_recommendations": len(ai_result["recommendations"]),
        "saved_recommendations": len(saved_recommendations),
        "skipped_duplicates": skipped_recommendations,
        "recommendations": saved_recommendations
    }
