
from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel, HttpUrl

from app.forensics.url_analyzer import analyze_url
from app.api.auth import get_current_user


router = APIRouter(
    prefix="/url-analysis",
    tags=["URL Investigation"],
    dependencies=[Depends(get_current_user)]
)


class URLRequest(BaseModel):
    url: HttpUrl


@router.post("/analyze")
def analyze_suspicious_url(request: URLRequest):

    try:
        result = analyze_url(str(request.url))

        return {
            "status": "Analysis completed",
            "result": result
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )
