from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict


class EvidenceResponse(BaseModel):
    id: int
    case_id: int
    original_filename: str
    stored_filename: str
    file_size: int
    sha256_hash: str
    file_type: Optional[str] = None
    uploaded_at: datetime
    description: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)