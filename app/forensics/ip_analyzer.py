
import ipaddress
import socket


def analyze_ip(ip_address: str):

    try:
        ip = ipaddress.ip_address(ip_address.strip())

    except ValueError:
        raise ValueError("Invalid IP address")

    findings = []

    if ip.is_private:
        findings.append("Private IP address")

    if ip.is_loopback:
        findings.append("Loopback IP address")

    if ip.is_multicast:
        findings.append("Multicast IP address")

    if ip.is_reserved:
        findings.append("Reserved IP address")

    if ip.is_global:
        findings.append("Public global IP address")

    reverse_dns = None

    if ip.is_global:
        try:
            reverse_dns = socket.gethostbyaddr(str(ip))[0]
        except (socket.herror, socket.gaierror, OSError):
            reverse_dns = "No reverse DNS record found"

    return {
        "ip_address": str(ip),
        "ip_version": ip.version,
        "is_private": ip.is_private,
        "is_global": ip.is_global,
        "is_loopback": ip.is_loopback,
        "is_reserved": ip.is_reserved,
        "reverse_dns": reverse_dns,
        "findings": findings,
        "disclaimer": (
            "IP classification and reverse DNS do not identify "
            "a person or prove malicious activity."
        )
    }
