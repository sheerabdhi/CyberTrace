
import hashlib
import json

from datetime import datetime
from sqlalchemy.orm import Session

from app.models.evidence_activity import EvidenceActivity


def calculate_entry_hash(activity):
    timestamp = activity.timestamp

    if isinstance(timestamp, datetime):
        timestamp = timestamp.isoformat(timespec="microseconds")

    record = {
        "id": activity.id,
        "evidence_id": activity.evidence_id,
        "action": activity.action,
        "actor": activity.actor,
        "details": activity.details,
        "timestamp": timestamp,
        "previous_hash": activity.previous_hash
    }

    content = json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    )

    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def initialize_audit_chain(db: Session):
    activities = (
        db.query(EvidenceActivity)
        .order_by(EvidenceActivity.id.asc())
        .all()
    )

    previous_hash = None

    for activity in activities:
        activity.previous_hash = previous_hash
        activity.entry_hash = calculate_entry_hash(activity)

        previous_hash = activity.entry_hash

    db.commit()

    return len(activities)


def record_activity(
    db: Session,
    evidence_id: int,
    action: str,
    details: str = "",
    actor: str = "system"
):
    try:
        previous_activity = (
            db.query(EvidenceActivity)
            .order_by(EvidenceActivity.id.desc())
            .first()
        )

        previous_hash = (
            previous_activity.entry_hash
            if previous_activity else None
        )

        activity = EvidenceActivity(
            evidence_id=evidence_id,
            action=action,
            details=details,
            actor=actor,
            timestamp=datetime.utcnow(),
            previous_hash=previous_hash
        )

        db.add(activity)
        db.flush()

        activity.entry_hash = calculate_entry_hash(activity)

        db.commit()
        db.refresh(activity)

        return activity

    except Exception:
        db.rollback()
        raise


def verify_audit_chain(db: Session):
    activities = (
        db.query(EvidenceActivity)
        .order_by(EvidenceActivity.id.asc())
        .all()
    )

    expected_previous_hash = None

    for activity in activities:

        if activity.previous_hash != expected_previous_hash:
            return {
                "valid": False,
                "tampered_entry_id": activity.id,
                "reason": "Previous hash does not match."
            }

        calculated_hash = calculate_entry_hash(activity)

        if activity.entry_hash != calculated_hash:
            return {
                "valid": False,
                "tampered_entry_id": activity.id,
                "reason": "Entry hash does not match."
            }

        expected_previous_hash = activity.entry_hash

    return {
        "valid": True,
        "total_entries_verified": len(activities),
        "message": "Audit chain verification successful."
    }
