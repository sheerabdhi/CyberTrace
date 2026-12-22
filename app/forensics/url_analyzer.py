from urllib.parse import urlparse
import re


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "account",
    "password",
    "banking",
    "secure",
    "update",
    "confirm"
]


def analyze_url(url: str):

    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty")

    if not re.match(r"^https?://", url, re.IGNORECASE):
        raise ValueError("Only HTTP and HTTPS URLs are supported")

    parsed = urlparse(url)

    hostname = parsed.hostname

    if not hostname:
        raise ValueError("Invalid URL hostname")

    findings = []

    if parsed.scheme.lower() == "http":
        findings.append("URL does not use HTTPS")

    if hostname.count(".") >= 3:
        findings.append("URL contains multiple subdomains")

    if "@" in url:
        findings.append("URL contains an @ symbol")

    if re.search(r"\d+\.\d+\.\d+\.\d+", hostname):
        findings.append("URL uses an IP address instead of a domain")

    if len(url) > 100:
        findings.append("URL is unusually long")

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in url.lower():
            findings.append(
                f"URL contains suspicious keyword: {keyword}"
            )

    risk_level = "LOW"

    if len(findings) >= 4:
        risk_level = "HIGH"
    elif len(findings) >= 2:
        risk_level = "MEDIUM"

    return {
        "url": url,
        "scheme": parsed.scheme,
        "hostname": hostname,
        "path": parsed.path,
        "query": parsed.query,
        "findings": findings,
        "risk_level": risk_level,
        "disclaimer": (
            "Heuristic findings only. "
            "This analysis does not prove that a URL is malicious."
        )
    }