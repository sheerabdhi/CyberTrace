
from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel

from app.forensics.domain_analyzer import analyze_domain
from app.api.auth import get_current_user


router = APIRouter(
    prefix="/domain-analysis",
    tags=["Domain Investigation"],
    dependencies=[Depends(get_current_user)]
)


class DomainRequest(BaseModel):
    domain: str


@router.post("/analyze")
def analyze_domain_name(request: DomainRequest):

    try:
        result = analyze_domain(request.domain)

        return {
            "status": "Domain analysis completed",
            "result": result
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )
