
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlparse
import re


def analyze_email(file_path: str):

    email_path = Path(file_path)

    if not email_path.exists():
        raise FileNotFoundError("Email file not found")

    # Read original evidence without modifying it
    raw_data = email_path.read_bytes()
    raw_data = raw_data.lstrip(b"\r\n")

    message = BytesParser(
        policy=policy.default
    ).parsebytes(raw_data)

    # Extract email information
    sender = parseaddr(message.get("From", ""))[1]
    receiver = parseaddr(message.get("To", ""))[1]
    reply_to = parseaddr(message.get("Reply-To", ""))[1]

    subject = str(message.get("Subject", ""))
    date = str(message.get("Date", ""))

    # Extract headers
    headers = {
        key: str(value)
        for key, value in message.items()
    }

    # Extract email body
    body = ""

    if message.is_multipart():
        for part in message.walk():
            if part.get_content_type() == "text/plain":
                try:
                    body += part.get_content()
                except Exception:
                    pass
    else:
        try:
            body = message.get_content()
        except Exception:
            body = ""

    # Extract URLs
    urls = re.findall(
        r"https?://[^\s<>\"']+",
        body,
        re.IGNORECASE
    )

    # Extract attachments
    attachments = []

    for part in message.walk():
        filename = part.get_filename()

        if filename:
            attachments.append(filename)

    # --------------------------------
    # EMAIL RISK ANALYSIS
    # --------------------------------

    risk_score = 0
    risk_findings = []

    # 1. Sender and Reply-To mismatch
    if sender and reply_to and sender.lower() != reply_to.lower():
        risk_score += 30
        risk_findings.append(
            "Sender and Reply-To addresses do not match"
        )

    # 2. Suspicious words
    suspicious_words = [
        "urgent",
        "verify",
        "password",
        "account suspended",
        "immediately",
        "click here",
        "bank details",
        "confirm your account"
    ]

    email_text = (subject + " " + body).lower()

    detected_words = [
        word for word in suspicious_words
        if word in email_text
    ]

    if detected_words:
        risk_score += min(len(detected_words) * 10, 30)
        risk_findings.append(
            "Suspicious words detected: "
            + ", ".join(detected_words)
        )

    # 3. URL analysis
    for url in urls:

        parsed_url = urlparse(url)

        if parsed_url.scheme.lower() != "https":
            risk_score += 15
            risk_findings.append(
                "Email contains a non-HTTPS URL: " + url
            )

        hostname = parsed_url.hostname or ""

        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", hostname):
            risk_score += 20
            risk_findings.append(
                "URL uses an IP address instead of a domain: " + url
            )

    # 4. Missing important headers
    if not sender:
        risk_score += 10
        risk_findings.append("Sender header is missing")

    if not subject:
        risk_score += 5
        risk_findings.append("Subject header is missing")

    # Limit score to 100
    risk_score = min(risk_score, 100)

    # Determine risk level
    if risk_score >= 60:
        risk_level = "HIGH"
    elif risk_score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    if not risk_findings:
        risk_findings.append(
            "No suspicious indicators detected by the current rules"
        )

    risk_analysis = {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "findings": risk_findings,
        "disclaimer": (
            "This is a rule-based assessment. "
            "A risk score does not prove that an email is malicious."
        )
    }

    return {
        "sender": sender,
        "receiver": receiver,
        "reply_to": reply_to,
        "subject": subject,
        "date": date,
        "headers": headers,
        "urls": urls,
        "attachments": attachments,
        "risk_analysis": risk_analysis
    }
