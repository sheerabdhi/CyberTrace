
from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel

from app.forensics.ip_analyzer import analyze_ip
from app.api.auth import get_current_user


router = APIRouter(
    prefix="/ip-analysis",
    tags=["IP Investigation"],
    dependencies=[Depends(get_current_user)]
)


class IPRequest(BaseModel):
    ip_address: str


@router.post("/analyze")
def analyze_ip_address(request: IPRequest):

    try:
        result = analyze_ip(request.ip_address)

        return {
            "status": "IP analysis completed",
            "result": result
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )
