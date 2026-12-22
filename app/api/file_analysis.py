
import hashlib

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.database import get_db
from app.models.evidence import Evidence
from app.forensics.file_signature import analyze_file_signature
from app.api.auth import get_current_user


router = APIRouter(
    prefix="/file-analysis",
    tags=["File Forensics"],
    dependencies=[Depends(get_current_user)]
)


@router.post("/analyze/{evidence_id}")
def analyze_evidence_file(
    evidence_id: int,
    db: Session = Depends(get_db)
):

    # Find evidence in the database
    evidence = db.query(Evidence).filter(
        Evidence.id == evidence_id
    ).first()

    if not evidence:
        raise HTTPException(
            status_code=404,
            detail="Evidence not found"
        )

    file_path = Path(evidence.file_path)

    if not file_path.exists():
        raise HTTPException(
            status_code=404,
            detail="Evidence file is missing"
        )

    # Verify evidence integrity before analysis
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    current_hash = sha256.hexdigest()

    if current_hash != evidence.sha256_hash:
        raise HTTPException(
            status_code=409,
            detail="Evidence integrity verification failed"
        )

    # Perform file signature analysis
    try:
        result = analyze_file_signature(str(file_path))

        return {
            "evidence_id": evidence.id,
            "filename": evidence.original_filename,
            "integrity_status": "VERIFIED",
            "signature_analysis": result
        }

    except FileNotFoundError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error)
        )

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"File analysis failed: {str(error)}"
        )
