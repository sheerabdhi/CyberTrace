
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.database import get_db
from app.models.evidence import Evidence
from app.models.evidence_activity import EvidenceActivity
from app.services.audit_service import verify_audit_chain
from app.api.auth import get_current_user

router = APIRouter(
    prefix="/chain-of-custody",
    tags=["Chain of Custody"],
    dependencies=[Depends(get_current_user)]
)


@router.get("/evidence/{evidence_id}")
def get_evidence_history(
    evidence_id: int,
    db: Session = Depends(get_db)
):
    evidence = db.query(Evidence).filter(
        Evidence.id == evidence_id
    ).first()

    if not evidence:
        raise HTTPException(
            status_code=404,
            detail="Evidence not found"
        )

    activities = db.query(EvidenceActivity).filter(
        EvidenceActivity.evidence_id == evidence_id
    ).order_by(
        EvidenceActivity.id.asc()
    ).all()

    return {
        "evidence_id": evidence_id,
        "filename": evidence.original_filename,
        "total_activities": len(activities),
        "history": [
            {
                "id": activity.id,
                "action": activity.action,
                "actor": activity.actor,
                "details": activity.details,
                "timestamp": activity.timestamp,
                "previous_hash": activity.previous_hash,
                "entry_hash": activity.entry_hash
            }
            for activity in activities
        ]
    }


@router.get("/verify")
def verify_chain(
    db: Session = Depends(get_db)
):
    return verify_audit_chain(db)
