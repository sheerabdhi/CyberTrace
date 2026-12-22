
def correlate_evidence(
    email_result=None,
    url_results=None,
    domain_results=None,
    ip_results=None
):

    findings = []
    relationships = []

    email_result = email_result or {}
    url_results = url_results or []
    domain_results = domain_results or []
    ip_results = ip_results or []

    # Extract domains and URLs from email
    email_urls = email_result.get("urls", [])

    for url in email_urls:
        findings.append({
            "source": "EMAIL",
            "type": "URL_FOUND",
            "value": url
        })

    # Correlate email URLs with URL analysis
    for email_url in email_urls:

        for url_result in url_results:

            analyzed_url = url_result.get("url", "")

            if email_url.lower() == analyzed_url.lower():

                relationships.append({
                    "source": "EMAIL",
                    "target": "URL_ANALYSIS",
                    "value": email_url,
                    "relationship": "EMAIL_CONTAINS_ANALYZED_URL"
                })

    # Correlate URL hostnames with domain results
    for url_result in url_results:

        hostname = url_result.get("hostname", "").lower()

        for domain_result in domain_results:

            domain = domain_result.get("domain", "").lower()

            if hostname == domain:

                relationships.append({
                    "source": "URL_ANALYSIS",
                    "target": "DOMAIN_ANALYSIS",
                    "value": hostname,
                    "relationship": "URL_USES_DOMAIN"
                })

            if domain in url_result.get("hostname", "").lower() and hostname != domain:
                if hostname.endswith("." + domain):
                    relationships.append({
                        "source": "URL_ANALYSIS",
                        "target": "DOMAIN_ANALYSIS",
                        "value": hostname,
                        "relationship": "URL_USES_SUBDOMAIN"
                    })

    # Correlate domain IP addresses with IP analysis
    for domain_result in domain_results:

        domain_ips = domain_result.get("ip_addresses", [])

        for ip_result in ip_results:

            analyzed_ip = ip_result.get("ip_address", "")

            if analyzed_ip in domain_ips:

                relationships.append({
                    "source": "DOMAIN_ANALYSIS",
                    "target": "IP_ANALYSIS",
                    "value": analyzed_ip,
                    "relationship": "DOMAIN_RESOLVES_TO_IP"
                })

    return {
        "total_findings": len(findings),
        "total_relationships": len(relationships),
        "findings": findings,
        "relationships": relationships,
        "disclaimer": (
            "Correlations indicate shared indicators, "
            "not proof of malicious activity."
        )
    }
