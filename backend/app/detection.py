
from datetime import datetime, timezone, timedelta

from sqlalchemy.orm import Session

from app.models import SecurityEvent, SecurityAlert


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
