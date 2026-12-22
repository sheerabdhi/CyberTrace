from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict


class CaseCreate(BaseModel):
    case_number: str
    title: str
    description: Optional[str] = None
    status: str = "OPEN"
    priority: str = "MEDIUM"


class CaseResponse(BaseModel):
    id: int
    case_number: str
    title: str
    description: Optional[str]
    status: str
    priority: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)