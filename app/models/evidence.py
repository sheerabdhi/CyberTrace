from datetime import datetime

from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from app.database.database import Base


class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(Integer, primary_key=True, index=True)

    case_id = Column(
        Integer,
        ForeignKey("investigation_cases.id"),
        nullable=False
    )

    original_filename = Column(String(255), nullable=False)

    stored_filename = Column(String(255), nullable=False)

    file_path = Column(String(500), nullable=False)

    file_size = Column(Integer, nullable=False)

    sha256_hash = Column(String(64), nullable=False)

    file_type = Column(String(100), nullable=True)

    uploaded_at = Column(DateTime, default=datetime.utcnow)

    description = Column(Text, nullable=True)