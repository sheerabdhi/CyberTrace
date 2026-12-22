
from datetime import datetime

from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    ForeignKey
)

from app.database.database import Base


class EvidenceActivity(Base):

    __tablename__ = "evidence_activities"

    id = Column(Integer, primary_key=True, index=True)

    evidence_id = Column(
        Integer,
        ForeignKey("evidence.id"),
        nullable=False
    )

    action = Column(String(100), nullable=False)

    actor = Column(String(100), default="system")

    details = Column(Text, nullable=True)

    timestamp = Column(
        DateTime,
        default=datetime.utcnow
    )

    previous_hash = Column(
        String(64),
        nullable=True
    )

    entry_hash = Column(
        String(64),
        nullable=True
    )
