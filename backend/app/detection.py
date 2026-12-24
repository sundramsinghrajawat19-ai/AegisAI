
from datetime import datetime, timezone, timedelta

from sqlalchemy.orm import Session

from app.models import SecurityEvent, SecurityAlert, SecurityIncident


def detect_brute_force(db: Session, source_ip: str):

    time_limit = datetime.now(timezone.utc) - timedelta(minutes=5)

    failed_attempts = db.query(SecurityEvent).filter(
        SecurityEvent.event_type == "failed_login",
        SecurityEvent.source_ip == source_ip,
        SecurityEvent.timestamp >= time_limit
    ).count()

    detected = failed_attempts >= 5

    alert_created = False

    if detected:

        existing_alert = db.query(SecurityAlert).filter(
            SecurityAlert.alert_type == "brute_force",
            SecurityAlert.source_ip == source_ip,
            SecurityAlert.status == "open"
        ).first()

        if not existing_alert:

            new_alert = SecurityAlert(
                alert_type="brute_force",
                source_ip=source_ip,
                severity="high",
                description=f"{failed_attempts} failed login attempts detected from {source_ip} within 5 minutes",
                status="open"
            )

            db.add(new_alert)
            db.commit()

            alert_created = True

    return {
        "detected": detected,
        "attempts": failed_attempts,
        "threshold": 5,
        "source_ip": source_ip,
        "alert_created": alert_created
    }
def detect_port_scan(db: Session, source_ip: str):

    time_limit = datetime.now(timezone.utc) - timedelta(minutes=5)

    unique_ports = db.query(
        SecurityEvent.destination_port
    ).filter(
        SecurityEvent.source_ip == source_ip,
        SecurityEvent.destination_port.isnot(None),
        SecurityEvent.timestamp >= time_limit
    ).distinct().count()

    detected = unique_ports >= 5

    alert_created = False

    if detected:

        existing_alert = db.query(SecurityAlert).filter(
            SecurityAlert.alert_type == "port_scan",
            SecurityAlert.source_ip == source_ip,
            SecurityAlert.status == "open"
        ).first()

        if not existing_alert:

            new_alert = SecurityAlert(
                alert_type="port_scan",
                source_ip=source_ip,
                severity="high",
                description=f"Connections to {unique_ports} different destination ports detected from {source_ip} within 5 minutes",
                status="open"
            )

            db.add(new_alert)
            db.commit()

            alert_created = True

    return {
        "detected": detected,
        "unique_ports": unique_ports,
        "threshold": 5,
        "source_ip": source_ip,
        "alert_created": alert_created
    }

def correlate_alerts(db: Session, source_ip: str):

    alerts = db.query(SecurityAlert).filter(
        SecurityAlert.source_ip == source_ip,
        SecurityAlert.status.in_(["open", "investigating"])
    ).all()

    alert_types = list(set(alert.alert_type for alert in alerts))

    correlated = len(alert_types) >= 2
    incident_created = False

    if correlated:

        existing_incident = db.query(SecurityIncident).filter(
            SecurityIncident.source_ip == source_ip,
            SecurityIncident.status == "open"
        ).first()

        if not existing_incident:

            new_incident = SecurityIncident(
                source_ip=source_ip,
                title="Multiple Suspicious Activities Detected",
                severity="critical",
                description=(
                    f"Multiple alert types detected from {source_ip}: "
                    f"{', '.join(alert_types)}"
                ),
                status="open"
            )

            db.add(new_incident)
            db.flush()

            for alert in alerts:
                alert.incident_id = new_incident.id

            db.commit()

            incident_created = True

    return {
        "source_ip": source_ip,
        "correlated": correlated,
        "alert_types": alert_types,
        "total_alerts": len(alerts),
        "incident_created": incident_created
    }