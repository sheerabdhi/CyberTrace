
import hashlib
import mimetypes
import uuid

from pathlib import Path

from fastapi import (
    APIRouter,
    Depends,
    UploadFile,
    File,
    Form,
    HTTPException
)
from sqlalchemy.orm import Session

from app.database.database import get_db
from app.models.case import InvestigationCase
from app.models.evidence import Evidence
from app.schemas.evidence import EvidenceResponse
from app.services.audit_service import record_activity
from app.api.auth import get_current_user


router = APIRouter(
    prefix="/evidence",
    tags=["Evidence Management"],
    dependencies=[Depends(get_current_user)]
)

UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(exist_ok=True)

MAX_FILE_SIZE = 20 * 1024 * 1024


# 1. Upload Evidence
@router.post("/upload", response_model=EvidenceResponse)
async def upload_evidence(
    case_id: int = Form(...),
    description: str = Form(""),
    file: UploadFile = File(...),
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

    if not file.filename:
        raise HTTPException(
            status_code=400,
            detail="Filename is missing"
        )

    original_filename = Path(file.filename).name
    extension = Path(original_filename).suffix
    stored_filename = f"{uuid.uuid4().hex}{extension}"

    file_path = UPLOAD_DIR / stored_filename

    sha256 = hashlib.sha256()
    file_size = 0

    try:
        with open(file_path, "wb") as destination:

            while True:
                chunk = await file.read(1024 * 1024)

                if not chunk:
                    break

                file_size += len(chunk)

                if file_size > MAX_FILE_SIZE:
                    raise HTTPException(
                        status_code=413,
                        detail="File size exceeds 20 MB limit"
                    )

                sha256.update(chunk)
                destination.write(chunk)

        if file_size == 0:
            raise HTTPException(
                status_code=400,
                detail="Empty files are not allowed"
            )

        file_type = (
            mimetypes.guess_type(original_filename)[0]
            or file.content_type
            or "application/octet-stream"
        )

        new_evidence = Evidence(
            case_id=case_id,
            original_filename=original_filename,
            stored_filename=stored_filename,
            file_path=str(file_path.resolve()),
            file_size=file_size,
            sha256_hash=sha256.hexdigest(),
            file_type=file_type,
            description=description
        )

        db.add(new_evidence)
        db.commit()
        db.refresh(new_evidence)

    except Exception:
        db.rollback()

        if file_path.exists():
            file_path.unlink()

        raise

    finally:
        await file.close()

    # Record upload in Chain of Custody
    record_activity(
        db=db,
        evidence_id=new_evidence.id,
        action="EVIDENCE_UPLOADED",
        details=f"Evidence uploaded: {original_filename}"
    )

    return new_evidence


# 2. Verify Evidence Integrity
@router.get("/{evidence_id}/verify")
def verify_evidence(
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

    file_path = Path(evidence.file_path)

    if not file_path.exists():
        raise HTTPException(
            status_code=404,
            detail="Original evidence file is missing"
        )

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    current_hash = sha256.hexdigest()

    is_valid = current_hash == evidence.sha256_hash

    # Record integrity verification in Chain of Custody
    record_activity(
        db=db,
        evidence_id=evidence.id,
        action=(
            "INTEGRITY_VERIFIED"
            if is_valid
            else "INTEGRITY_FAILED"
        ),
        details=(
            "SHA-256 verification: "
            + ("VERIFIED" if is_valid else "MODIFIED")
        )
    )

    return {
        "evidence_id": evidence.id,
        "filename": evidence.original_filename,
        "original_hash": evidence.sha256_hash,
        "current_hash": current_hash,
        "integrity_status": (
            "VERIFIED" if is_valid else "MODIFIED"
        ),
        "is_integrity_valid": is_valid
    }


# 3. Get Evidence by Case
@router.get(
    "/case/{case_id}",
    response_model=list[EvidenceResponse]
)
def get_case_evidence(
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

    return evidence_list
