
import hashlib
import ipaddress
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.database import get_db
from app.models.evidence import Evidence

from app.forensics.email_analyzer import analyze_email
from app.forensics.url_analyzer import analyze_url
from app.forensics.domain_analyzer import analyze_domain
from app.forensics.ip_analyzer import analyze_ip
from app.forensics.correlation_engine import correlate_evidence
from app.api.auth import get_current_user


router = APIRouter(
    prefix="/correlation",
    tags=["Evidence Correlation"],
    dependencies=[Depends(get_current_user)]
)

@router.post("/analyze")
def analyze_evidence_correlation(data: dict[str, Any]):

    result = correlate_evidence(
        email_result=data.get("email_result"),
        url_results=data.get("url_results"),
        domain_results=data.get("domain_results"),
        ip_results=data.get("ip_results")
    )

    return {
        "status": "Evidence correlation completed",
        "result": result
    }

def calculate_investigation_risk(
    email_analyses,
    url_results,
    domain_results,
    ip_results
):

    risk_levels = {
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3
    }

    observed_risks = []

    for email in email_analyses:
        email_risk = email["result"].get(
            "risk_analysis", {}
        ).get("risk_level", "LOW")

        observed_risks.append(email_risk)

    for url in url_results:
        observed_risks.append(
            url.get("risk_level", "LOW")
        )

    highest_risk = max(
        observed_risks,
        key=lambda risk: risk_levels.get(risk, 1),
        default="LOW"
    )

    return {
        "overall_risk_level": highest_risk,
        "emails_evaluated": len(email_analyses),
        "urls_evaluated": len(url_results),
        "domains_evaluated": len(domain_results),
        "ips_evaluated": len(ip_results),
        "assessment_method": "Highest observed analyzer risk",
        "disclaimer": (
            "This is a heuristic summary based on individual "
            "analyzer results. It does not prove malicious activity."
        )
    }


@router.post("/analyze-case/{case_id}")
def analyze_case_correlation(
    case_id: int,
    db: Session = Depends(get_db)
):

    evidence_list = (
        db.query(Evidence)
        .filter(Evidence.case_id == case_id)
        .all()
    )

    if not evidence_list:
        raise HTTPException(
            status_code=404,
            detail="No evidence found for this case"
        )

    email_analyses = []
    email_urls = []

    url_results = []
    domain_results = []
    ip_results = []

    skipped_evidence = []
    duplicate_evidence = []
    analysis_errors = []

    # Track previously processed email hashes
    seen_email_hashes = {}

    # Step 1: Verify and analyze email evidence
    for evidence in evidence_list:

        if not evidence.original_filename.lower().endswith(".eml"):
            continue

        file_path = Path(evidence.file_path)

        if not file_path.exists():
            skipped_evidence.append({
                "evidence_id": evidence.id,
                "reason": "Evidence file not found"
            })
            continue

        try:
            file_hash = hashlib.sha256(
                file_path.read_bytes()
            ).hexdigest()

            if file_hash != evidence.sha256_hash:
                skipped_evidence.append({
                    "evidence_id": evidence.id,
                    "reason": "SHA-256 integrity verification failed"
                })
                continue

            # Check whether this email was already analyzed
            if file_hash in seen_email_hashes:

                duplicate_evidence.append({
                    "evidence_id": evidence.id,
                    "duplicate_of": seen_email_hashes[file_hash],
                    "sha256_hash": file_hash
                })

                continue

            seen_email_hashes[file_hash] = evidence.id

            email_result = analyze_email(str(file_path))

            email_analyses.append({
                "evidence_id": evidence.id,
                "result": email_result
            })

            for url in email_result.get("urls", []):

                if url.lower() not in [
                    existing.lower() for existing in email_urls
                ]:
                    email_urls.append(url)

        except Exception as error:
            analysis_errors.append({
                "evidence_id": evidence.id,
                "error": str(error)
            })

    # Step 2: Analyze extracted URLs
    for url in email_urls:

        try:
            url_result = analyze_url(url)
            url_results.append(url_result)

            hostname = url_result.get("hostname", "")

            try:
                ipaddress.ip_address(hostname)
                is_ip_address = True
            except ValueError:
                is_ip_address = False

            if is_ip_address:

                if hostname not in [
                    item["ip_address"] for item in ip_results
                ]:
                    ip_results.append(analyze_ip(hostname))

            elif hostname:

                domain_result = analyze_domain(hostname)
                domain_results.append(domain_result)

                # Step 3: Analyze resolved IP addresses
                for ip in domain_result.get("ip_addresses", []):

                    if ip not in [
                        item["ip_address"] for item in ip_results
                    ]:
                        ip_results.append(analyze_ip(ip))

        except Exception as error:
            analysis_errors.append({
                "url": url,
                "error": str(error)
            })

    # Step 4: Correlate collected results
    combined_email_result = {
        "urls": email_urls
    }
    risk_summary = calculate_investigation_risk(
        email_analyses=email_analyses,
        url_results=url_results,
        domain_results=domain_results,
        ip_results=ip_results
    )

    correlation_result = correlate_evidence(
        email_result=combined_email_result,
        url_results=url_results,
        domain_results=domain_results,
        ip_results=ip_results
    )

    return {
        "status": "Case evidence correlation completed",
        "case_id": case_id,
        "evidence_count": len(evidence_list),
        "emails_analyzed": len(email_analyses),
        "duplicates_detected": len(duplicate_evidence),
        "urls_analyzed": len(url_results),
        "domains_analyzed": len(domain_results),
        "ips_analyzed": len(ip_results),
        "email_analyses": email_analyses,
        "url_analyses": url_results,
        "domain_analyses": domain_results,
        "ip_analyses": ip_results,
        "duplicate_evidence": duplicate_evidence,
        "skipped_evidence": skipped_evidence,
        "analysis_errors": analysis_errors,
        "correlation": correlation_result,
	"risk_summary": risk_summary,
        "disclaimer": (
            "Automated correlations identify shared indicators. "
            "They do not prove malicious activity or identify "
            "the person responsible."
        )
    }
