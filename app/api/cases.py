
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.database import get_db
from app.models.case import InvestigationCase
from app.schemas.case import CaseCreate, CaseResponse
from app.api.auth import get_current_user

router = APIRouter(
    prefix="/cases",
    tags=["Case Management"],
    dependencies=[Depends(get_current_user)]
)


@router.post("/", response_model=CaseResponse)
def create_case(
    case: CaseCreate,
    db: Session = Depends(get_db)
):
    existing_case = db.query(InvestigationCase).filter(
        InvestigationCase.case_number == case.case_number
    ).first()

    if existing_case:
        raise HTTPException(
            status_code=400,
            detail="Case number already exists"
        )

    new_case = InvestigationCase(**case.model_dump())

    db.add(new_case)
    db.commit()
    db.refresh(new_case)

    return new_case


@router.get("/", response_model=list[CaseResponse])
def get_all_cases(db: Session = Depends(get_db)):
    return db.query(InvestigationCase).all()


@router.get("/{case_id}", response_model=CaseResponse)
def get_case(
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

    return case
