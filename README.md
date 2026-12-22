# CyberTrace – Unified Digital Forensics and Cybercrime Investigation Toolkit

## About the Project
CyberTrace is a digital forensics toolkit designed to help investigators collect, examine, analyze, and preserve digital evidence during cybercrime investigations.

## Problem Statement
Cybercrime investigations involve examining different types of digital evidence. Manually analyzing files, emails, URLs, and network indicators can be time-consuming. CyberTrace provides a unified platform to simplify these forensic activities.

## Key Features
- Investigation Case Management
- Digital Evidence Upload and Management
- SHA-256 Evidence Hash Verification
- Email Forensic Analysis
- File Signature Analysis
- File Metadata Analysis
- URL Risk Analysis
- IP Address Analysis
- Domain Analysis
- Evidence Correlation
- Investigation Timeline
- Chain of Custody Tracking
- PDF Investigation Reports
- User Authentication and Login
- Investigator and Admin Roles

## Technologies Used
- Python 3.12
- FastAPI
- SQLite
- SQLAlchemy
- HTML, CSS and JavaScript
- JWT Authentication
- Argon2 Password Hashing
- ReportLab

## Installation

1. Clone the repository:

```bash
git clone YOUR_REPOSITORY_URL
```

2. Open the project folder:

```bash
cd CyberTrace
```

3. Create a virtual environment:

```bash
python -m venv venv
```

4. Activate it on Windows:

```powershell
.\venv\Scripts\Activate.ps1
```

5. Install dependencies:

```bash
pip install -r requirements.txt
```

6. Configure the JWT secret key using the `CYBERTRACE_SECRET_KEY` environment variable.

7. Start the application:

```bash
python -m uvicorn app.main:app --reload
```

8. Open the dashboard:

http://127.0.0.1:8000/

API documentation:

http://127.0.0.1:8000/docs

## Security Features
- Password hashing using Argon2.
- JWT-based authentication.
- Protected investigation APIs.
- SHA-256 evidence integrity verification.
- Hash-linked chain of custody records.

## Project Limitations
This is an academic prototype. Its heuristic analysis does not establish that a file, URL, or person is malicious. Hash verification confirms that a file matches its recorded hash, not its original authenticity. The system is not certified for court use.

## Future Enhancements
- Live threat intelligence integration.
- Advanced AI-based anomaly detection.
- Enhanced forensic visualization.
- Multi-investigator collaboration.
- Stronger audit-log protection.

## Project Type
Academic Project – Cyber Security and Digital Forensics.