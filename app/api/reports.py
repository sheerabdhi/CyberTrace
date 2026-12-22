
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from app.api.auth import get_current_user
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)

from app.database.database import get_db
from app.models.case import InvestigationCase
from app.models.evidence import Evidence
from app.models.evidence_activity import EvidenceActivity


router = APIRouter(
    prefix="/reports",
    tags=["Investigation Reports"],
    dependencies=[Depends(get_current_user)]
)
REPORT_DIR = Path("reports")
REPORT_DIR.mkdir(exist_ok=True)


@router.get("/case/{case_id}/pdf")
def generate_case_report(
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

    evidence_list = db.query(Evidence).filter(
        Evidence.case_id == case_id
    ).all()

    filename = f"CyberTrace_Case_{case_id}_Report.pdf"
    file_path = REPORT_DIR / filename

    styles = getSampleStyleSheet()
    story = []

    story.append(
        Paragraph(
            "CyberTrace - Digital Forensics Investigation Report",
            styles["Title"]
        )
    )

    story.append(Spacer(1, 20))

    story.append(
        Paragraph("1. Case Information", styles["Heading2"])
    )

    case_data = [
        ["Case Number", case.case_number],
        ["Case Title", case.title],
        ["Status", str(case.status)],
        ["Priority", str(case.priority)],
        ["Description", case.description or "Not provided"],
        ["Report Generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")]
    ]

    case_table = Table(case_data, colWidths=[130, 350])
    case_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.lightgrey),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 7)
    ]))

    story.append(case_table)
    story.append(Spacer(1, 20))

    story.append(
        Paragraph("2. Evidence Details", styles["Heading2"])
    )

    evidence_data = [
        ["ID", "Filename", "Size (bytes)", "SHA-256"]
    ]

    for evidence in evidence_list:
        evidence_data.append([
            str(evidence.id),
            Paragraph(
                evidence.original_filename,
                styles["Normal"]
            ),
            str(evidence.file_size),
            Paragraph(
                evidence.sha256_hash,
                styles["Normal"]
            )
        ])

    if not evidence_list:
        evidence_data.append(["-", "No evidence uploaded", "-", "-"])

    evidence_table = Table(
        evidence_data,
        colWidths=[30, 130, 65, 255],
        repeatRows=1
    )

    evidence_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.lightblue),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 6)
    ]))

    story.append(evidence_table)
    story.append(Spacer(1, 20))

    story.append(
        Paragraph("3. Chain of Custody History", styles["Heading2"])
    )

    activity_data = [
        ["Evidence ID", "Action", "Actor", "Timestamp", "Details"]
    ]

    for evidence in evidence_list:

        activities = db.query(EvidenceActivity).filter(
            EvidenceActivity.evidence_id == evidence.id
        ).order_by(EvidenceActivity.timestamp).all()

        for activity in activities:
            activity_data.append([
                str(evidence.id),
                activity.action,
                activity.actor or "system",
                activity.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                Paragraph(
                    activity.details or "",
                    styles["Normal"]
                )
            ])

    if len(activity_data) == 1:
        activity_data.append([
            "-", "No activities recorded", "-", "-", "-"
        ])

    activity_table = Table(
        activity_data,
        colWidths=[45, 90, 55, 110, 180],
        repeatRows=1
    )

    activity_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.lightblue),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 5)
    ]))

    story.append(activity_table)
    story.append(Spacer(1, 20))

    story.append(
        Paragraph(
            "Note: This report summarizes recorded case data. "
            "A matching SHA-256 hash does not independently prove "
            "the authenticity of evidence. This prototype report "
            "is not a court-certified forensic report.",
            styles["Italic"]
        )
    )

    document = SimpleDocTemplate(
        str(file_path),
        pagesize=A4
    )

    document.build(story)

    return FileResponse(
        path=str(file_path),
        filename=filename,
        media_type="application/pdf"
    )
