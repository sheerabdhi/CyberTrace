
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.database.database import Base, engine

# Database models
from app.models.case import InvestigationCase
from app.models.evidence import Evidence
from app.models.user import User
from app.models.evidence_activity import EvidenceActivity

# API routers
from app.api.auth import router as auth_router
from app.api.cases import router as cases_router
from app.api.evidence import router as evidence_router
from app.api.email_forensics import router as email_forensics_router
from app.api.file_analysis import router as file_analysis_router
from app.api.metadata_analysis import router as metadata_analysis_router
from app.api.chain_of_custody import router as chain_of_custody_router
from app.api.url_analysis import router as url_analysis_router
from app.api.ip_analysis import router as ip_analysis_router
from app.api.domain_analysis import router as domain_analysis_router
from app.api.correlation_analysis import router as correlation_router
from app.api.timeline import router as timeline_router
from app.api.reports import router as reports_router


# Frontend directory
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


# Create database tables
Base.metadata.create_all(bind=engine)


# Initialize FastAPI
app = FastAPI(
    title="CyberTrace",
    description="Unified Digital Forensics and Cybercrime Investigation Toolkit",
    version="1.0.0"
)


# Register API modules (only once)
app.include_router(auth_router)
app.include_router(cases_router)
app.include_router(evidence_router)
app.include_router(email_forensics_router)
app.include_router(file_analysis_router)
app.include_router(metadata_analysis_router)
app.include_router(chain_of_custody_router)
app.include_router(url_analysis_router)
app.include_router(ip_analysis_router)
app.include_router(domain_analysis_router)
app.include_router(correlation_router)
app.include_router(reports_router)
app.include_router(timeline_router)


# Health check
@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "project": "CyberTrace"
    }


# Dashboard homepage
@app.get("/")
def home():
    return FileResponse(FRONTEND_DIR / "index.html")


# Serve frontend static files
app.mount(
    "/",
    StaticFiles(directory=str(FRONTEND_DIR), html=True),
    name="frontend"
)
