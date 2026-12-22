
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.database import get_db
from app.models.case import InvestigationCase
from app.models.evidence import Evidence
from app.api.auth import get_current_user
from app.models.evidence_activity import EvidenceActivity


router = APIRouter(
    prefix="/timeline",
    tags=["Timeline Reconstruction"],
    dependencies=[Depends(get_current_user)]
)


@router.get("/case/{case_id}")
def reconstruct_timeline(
    case_id: int,
    db: Session = Depends(get_db)
):

    case = db.query(InvestigationCase).filter(
        InvestigationCase.id == case_id
    ).first()

    if not case:
        raise HTTPException(
            status_code=404,
            detail="Investigation case not found"
        )

    timeline = []

    evidence_list = db.query(Evidence).filter(
        Evidence.case_id == case_id
    ).all()

    for evidence in evidence_list:

        timeline.append({
            "timestamp": evidence.uploaded_at,
            "event": "EVIDENCE_UPLOADED",
            "evidence_id": evidence.id,
            "description": (
                "Evidence uploaded: "
                + evidence.original_filename
            )
        })

        activities = db.query(EvidenceActivity).filter(
            EvidenceActivity.evidence_id == evidence.id
        ).all()

        for activity in activities:

            timeline.append({
                "timestamp": activity.timestamp,
                "event": activity.action,
                "evidence_id": evidence.id,
                "description": activity.details
            })

    timeline.sort(
        key=lambda item: item["timestamp"]
    )

    return {
        "case_id": case_id,
        "case_number": case.case_number,
        "total_events": len(timeline),
        "timeline": timeline
    }
