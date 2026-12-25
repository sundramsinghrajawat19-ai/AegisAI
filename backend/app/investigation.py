
from sqlalchemy.orm import Session

from app.models import (
    SecurityIncident,
    SecurityAlert,
    SecurityEvent
)


# MITRE ATT&CK technique mappings
MITRE_TECHNIQUES = {
    "brute_force": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Repeated attempts to guess or obtain valid credentials."
    },
    "port_scan": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": "Probing systems to identify available network services."
    }
}


def investigate_incident(db: Session, incident_id: int):

    # 1. Retrieve incident
    incident = db.query(SecurityIncident).filter(
        SecurityIncident.id == incident_id
    ).first()

    if not incident:
        return None

    # 2. Retrieve associated alerts
    alerts = db.query(SecurityAlert).filter(
        SecurityAlert.incident_id == incident_id
    ).all()

    # 3. Retrieve security events
    events = db.query(SecurityEvent).filter(
        SecurityEvent.source_ip == incident.source_ip
    ).order_by(
        SecurityEvent.timestamp.asc()
    ).all()

    # 4. Analyze alert and event types
    alert_types = sorted(set(
        alert.alert_type for alert in alerts
    ))

    event_types = sorted(set(
        event.event_type for event in events
    ))

    # 5. Count suspicious activities
    total_failed_logins = sum(
        1 for event in events
        if event.event_type == "failed_login"
    )

    total_unique_ports = len(set(
        event.destination_port
        for event in events
        if event.destination_port is not None
    ))

    # 6. Generate investigation findings
    findings = []

    if total_failed_logins >= 5:
        findings.append(
            f"Multiple failed login attempts detected: "
            f"{total_failed_logins}"
        )

    if total_unique_ports >= 5:
        findings.append(
            f"Connections to multiple destination ports detected: "
            f"{total_unique_ports}"
        )

    if len(alert_types) >= 2:
        findings.append(
            "Multiple types of security alerts detected."
        )

    if not findings:
        findings.append(
            "No significant suspicious patterns identified "
            "by the current investigation rules."
        )

    # 7. Map alerts to MITRE ATT&CK
    mitre_mappings = []

    for alert_type in alert_types:
        technique = MITRE_TECHNIQUES.get(alert_type)

        if technique:
            mitre_mappings.append({
                **technique,
                "evidence": (
                    f"Alert type '{alert_type}' detected "
                    f"for source IP {incident.source_ip}."
                )
            })

    # 8. Return investigation report
    return {
        "incident_id": incident.id,
        "title": incident.title,
        "source_ip": incident.source_ip,
        "severity": incident.severity,
        "status": incident.status,
        "total_alerts": len(alerts),
        "alert_types": alert_types,
        "total_events": len(events),
        "event_types": event_types,
        "failed_login_attempts": total_failed_logins,
        "unique_destination_ports": total_unique_ports,
        "findings": findings,
        "mitre_attack_mappings": mitre_mappings
    }
