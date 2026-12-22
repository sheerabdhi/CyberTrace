
import socket
import re


def analyze_domain(domain: str):

    domain = domain.strip().lower()

    if domain.startswith("http://") or domain.startswith("https://"):
        raise ValueError("Enter a domain name, not a URL")

    if not domain or len(domain) > 253:
        raise ValueError("Invalid domain name")

    domain_pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"[a-z]{2,63}$"
    )

    if not re.match(domain_pattern, domain):
        raise ValueError("Invalid domain format")

    findings = []

    if "-" in domain:
        findings.append("Domain contains hyphen characters")

    if len(domain) > 30:
        findings.append("Domain name is unusually long")

    try:
        ip_addresses = list(
            dict.fromkeys(
                result[4][0]
                for result in socket.getaddrinfo(
                    domain,
                    None,
                    type=socket.SOCK_STREAM
                )
            )
        )

        dns_status = "RESOLVED"

    except socket.gaierror:
        ip_addresses = []
        dns_status = "NOT_RESOLVED"
        findings.append("Domain could not be resolved")

    return {
        "domain": domain,
        "dns_status": dns_status,
        "ip_addresses": ip_addresses,
        "findings": findings,
        "disclaimer": (
            "DNS resolution does not prove that a domain is safe "
            "or malicious."
        )
    }
