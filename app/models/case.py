from datetime import datetime

from sqlalchemy import Column, Integer, String, Text, DateTime
from app.database.database import Base


class InvestigationCase(Base):
    __tablename__ = "investigation_cases"

    id = Column(Integer, primary_key=True, index=True)
    case_number = Column(String(50), unique=True, nullable=False)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(30), default="OPEN")
    priority = Column(String(20), default="MEDIUM")
    created_at = Column(DateTime, default=datetime.utcnow)