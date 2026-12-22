from app.models.evidence import Evidence
from app.models.evidence_activity import EvidenceActivity
from app.database.database import SessionLocal
from app.services.audit_service import initialize_audit_chain

db = SessionLocal()

try:
    existing = db.query(EvidenceActivity).filter(
        EvidenceActivity.entry_hash.isnot(None)
    ).first()

    if existing:
        print("Initialization refused: Audit chain already contains hashed entries.")
    else:
        count = initialize_audit_chain(db)
        print(f"Successfully initialized {count} audit records.")

except Exception as error:
    print("Initialization failed:", error)

finally:
    db.close()