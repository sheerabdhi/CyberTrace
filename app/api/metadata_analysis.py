
import hashlib
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.database import get_db
from app.models.evidence import Evidence
from app.forensics.file_metadata import analyze_file_metadata
from app.api.auth import get_current_user


router = APIRouter(
    prefix="/metadata-analysis",
    tags=["File Metadata"],
    dependencies=[Depends(get_current_user)]
)


@router.get("/analyze/{evidence_id}")
def analyze_evidence_metadata(
    evidence_id: int,
    db: Session = Depends(get_db)
):
    # Find the evidence record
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

    # Verify the evidence has not changed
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

    # Extract metadata
    try:
        result = analyze_file_metadata(str(file_path))

        return {
            "evidence_id": evidence.id,
            "filename": evidence.original_filename,
            "integrity_status": "VERIFIED",
            "metadata": result
        }

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Metadata analysis failed: {str(error)}"
        )
