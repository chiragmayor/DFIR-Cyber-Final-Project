
"""
ThreatNova - URL Intelligence Engine
Static URL analysis, lexical risk scoring and optional DNS inspection.

This module is imported by app_final.py:
    from url_analysis import analyze_url
"""

import re
import socket
import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlsplit, unquote


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

URL_MAX_LENGTH = 4096
DNS_TIMEOUT = 3

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "verification",
    "password", "account", "secure", "update",
    "confirm", "banking", "wallet", "payment",
    "credential", "authenticate", "support",
    "suspended", "unlock", "recovery"
]

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl",
    "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "shorturl.at", "rb.gy", "tiny.cc"
}

SUSPICIOUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1",
    ".vbs", ".js", ".jar", ".msi", ".hta"
}

COMMON_SUSPICIOUS_PORTS = {
    8080, 8443, 8000, 8888, 3000
}


# ---------------------------------------------------------
# Helper functions
# ---------------------------------------------------------

def _registered_domain(host):
    """Extract the registered domain without requiring DNS."""

    if not host:
        return ""

    try:
        import tldextract

        extractor = tldextract.TLDExtract(suffix_list_urls=())
        result = extractor(host)

        if result.domain and result.suffix:
            return result.domain + "." + result.suffix

        if result.domain:
            return result.domain

    except Exception:
        pass

    parts = host.split(".")

    if len(parts) >= 2:
        return ".".join(parts[-2:])

    return host


def _is_ip_address(host):
    """Check whether the hostname is an IPv4 or IPv6 address."""

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _get_ip_type(host):
    """Return the IP address classification."""

    try:
        address = ipaddress.ip_address(host)

        if address.is_loopback:
            return "loopback"

        if address.is_private:
            return "private"

        if address.is_global:
            return "public"

        return "special"

    except ValueError:
        return "not_ip"


def _add_indicator(indicators, severity, message, evidence, points):
    """Add a structured security indicator."""

    indicators.append({
        "severity": severity,
        "message": message,
        "evidence": str(evidence),
        "points": points
    })


def _dns_lookup(host):
    """Perform an optional bounded DNS lookup."""

    old_timeout = socket.getdefaulttimeout()

    try:
        socket.setdefaulttimeout(DNS_TIMEOUT)

        records = socket.getaddrinfo(
            host,
            None,
            type=socket.SOCK_STREAM
        )

        addresses = sorted({
            record[4][0]
            for record in records
        })

        return {
            "status": "resolved" if addresses else "no_records",
            "addresses": addresses,
            "count": len(addresses)
        }

    except socket.gaierror as exc:
        return {
            "status": "resolution_failed",
            "addresses": [],
            "count": 0,
            "error": str(exc)
        }

    except OSError as exc:
        return {
            "status": "lookup_error",
            "addresses": [],
            "count": 0,
            "error": str(exc)
        }

    finally:
        socket.setdefaulttimeout(old_timeout)


# ---------------------------------------------------------
# Main URL analysis function
# ---------------------------------------------------------

def analyze_url(target, online=False):
    """
    Analyze a URL using static lexical heuristics.

    Parameters:
        target (str): URL supplied by the user.
        online (bool): If True, perform an optional DNS lookup.

    Returns:
        dict: Structured URL intelligence report.

    No webpage content is downloaded or executed.
    """

    if not isinstance(target, str):
        raise ValueError("URL must be provided as text.")

    target = target.strip()

    if not target:
        raise ValueError("Please enter a URL.")

    if len(target) > URL_MAX_LENGTH:
        raise ValueError(
            f"URL exceeds the maximum allowed length of "
            f"{URL_MAX_LENGTH} characters."
        )

    if any(ord(char) < 32 or ord(char) == 127 for char in target):
        raise ValueError("URL contains invalid control characters.")

    # Add a default scheme when the user omits one.
    if "://" not in target:
        target = "https://" + target

    try:
        parsed = urlsplit(target)
    except ValueError as exc:
        raise ValueError(f"Invalid URL: {exc}")

    scheme = parsed.scheme.lower()

    if scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.hostname:
        raise ValueError("URL must contain a valid hostname.")

    try:
        host = parsed.hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("Invalid internationalized hostname.")

    if len(host) > 253:
        raise ValueError("Hostname is too long.")

    if any(not label or len(label) > 63 for label in host.rstrip(".").split(".")):
        raise ValueError("Invalid hostname structure.")

    host = host.rstrip(".")

    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid URL port.")

    if port is None:
        port = 443 if scheme == "https" else 80

    path = parsed.path or "/"
    query = parsed.query
    fragment = parsed.fragment

    registered_domain = _registered_domain(host)

    is_ip = _is_ip_address(host)
    ip_type = _get_ip_type(host) if is_ip else "not_ip"

    subdomain = ""

    if not is_ip and host != registered_domain:
        if host.endswith("." + registered_domain):
            subdomain = host[:-len(registered_domain)-1]

    # -----------------------------------------------------
    # Lexical analysis
    # -----------------------------------------------------

    indicators = []

    breakdown = {
        "domain": 0,
        "structure": 0,
        "content": 0,
        "transport": 0
    }

    def add_risk(category, severity, message, evidence, points):
        breakdown[category] += points

        _add_indicator(
            indicators,
            severity,
            message,
            evidence,
            points
        )

    url_lower = target.lower()
    host_lower = host.lower()

    # -----------------------------------------------------
    # 1. Transport security
    # -----------------------------------------------------

    if scheme == "http":
        add_risk(
            "transport",
            "MEDIUM",
            "Unencrypted HTTP connection",
            "The URL uses HTTP instead of HTTPS.",
            12
        )

    if port not in (80, 443):
        if port in COMMON_SUSPICIOUS_PORTS:
            add_risk(
                "transport",
                "MEDIUM",
                "Non-standard web service port",
                f"URL uses port {port}.",
                8
            )
        else:
            add_risk(
                "transport",
                "LOW",
                "Non-default URL port",
                f"URL uses port {port}.",
                4
            )

    # -----------------------------------------------------
    # 2. Domain analysis
    # -----------------------------------------------------

    if is_ip:
        add_risk(
            "domain",
            "MEDIUM",
            "URL uses a direct IP address",
            f"Hostname is an IP address ({ip_type}).",
            15
        )

    if len(host) > 50:
        add_risk(
            "domain",
            "LOW",
            "Unusually long hostname",
            f"Hostname contains {len(host)} characters.",
            5
        )

    if len(host.split(".")) >= 5:
        add_risk(
            "domain",
            "MEDIUM",
            "Excessive hostname subdomains",
            f"Hostname: {host}",
            10
        )

    if "xn--" in host_lower:
        add_risk(
            "domain",
            "MEDIUM",
            "Internationalized or punycode hostname",
            host,
            12
        )

    if re.search(r"\d{4,}", host):
        add_risk(
            "domain",
            "LOW",
            "Long numeric sequence in hostname",
            host,
            5
        )

    if host_lower in SHORTENER_DOMAINS:
        add_risk(
            "domain",
            "MEDIUM",
            "Known URL shortening service",
            host,
            10
        )

    # -----------------------------------------------------
    # 3. URL structure
    # -----------------------------------------------------

    if "@" in parsed.netloc:
        add_risk(
            "structure",
            "HIGH",
            "URL contains user-information syntax",
            parsed.netloc,
            25
        )

    if "%" in target:
        add_risk(
            "structure",
            "LOW",
            "Percent-encoded URL characters",
            "URL contains percent encoding.",
            3
        )

    if len(target) > 150:
        add_risk(
            "structure",
            "MEDIUM",
            "Unusually long URL",
            f"URL length: {len(target)} characters.",
            8
        )

    if len(target) > 250:
        add_risk(
            "structure",
            "MEDIUM",
            "Very long URL structure",
            f"URL length: {len(target)} characters.",
            7
        )

    if target.count("//") > 1:
        add_risk(
            "structure",
            "LOW",
            "Multiple slash sequences",
            f"Found {target.count('//')} double-slash sequences.",
            5
        )

    if host_lower.count("-") >= 3:
        add_risk(
            "structure",
            "LOW",
            "Multiple hyphens in hostname",
            host,
            5
        )

    if len(parsed.query) > 150:
        add_risk(
            "structure",
            "LOW",
            "Unusually long query string",
            f"Query length: {len(parsed.query)} characters.",
            5
        )

    # -----------------------------------------------------
    # 4. Suspicious content indicators
    # -----------------------------------------------------

    matched_keywords = [
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in url_lower
    ]

    if matched_keywords:
        add_risk(
            "content",
            "MEDIUM",
            "Security-sensitive keywords in URL",
            ", ".join(matched_keywords),
            min(15, len(matched_keywords) * 5)
        )

    decoded_path = unquote(path).lower()

    for extension in SUSPICIOUS_EXTENSIONS:
        if decoded_path.endswith(extension):
            add_risk(
                "content",
                "HIGH",
                "Potentially executable file extension",
                extension,
                15
            )
            break

    if re.search(r"(?:password|token|session|api[_-]?key)=", query.lower()):
        add_risk(
            "content",
            "MEDIUM",
            "Sensitive-looking query parameter",
            "URL query contains a potentially sensitive parameter name.",
            8
        )

    # -----------------------------------------------------
    # Risk score calculation
    # -----------------------------------------------------

    total_score = sum(breakdown.values())

    risk_score = min(total_score, 89)

    if risk_score >= 55:
        risk_level = "HIGH"

    elif risk_score >= 28:
        risk_level = "MEDIUM"

    elif risk_score >= 10:
        risk_level = "LOW"

    else:
        risk_level = "MINIMAL"

    # -----------------------------------------------------
    # Recommendations
    # -----------------------------------------------------

    recommendations = [
        "Verify the registered domain independently before interacting with the website.",
        "Do not enter passwords, payment information, or personal data into an unverified website.",
        "Check the URL through a trusted threat-intelligence service if further reputation evidence is required."
    ]

    if is_ip:
        recommendations.append(
            "Confirm the IP address belongs to the intended service."
        )

    if scheme == "http":
        recommendations.append(
            "Prefer a verified HTTPS endpoint for sensitive communication."
        )

    if matched_keywords:
        recommendations.append(
            "Review the destination carefully because security-sensitive words alone do not establish malicious intent."
        )

    if host_lower in SHORTENER_DOMAINS:
        recommendations.append(
            "Verify the final destination of the shortened URL using a trusted method."
        )

    # -----------------------------------------------------
    # Network evidence
    # -----------------------------------------------------

    network = {
        "lookup_requested": bool(online),
        "status": "not_performed",
        "addresses": [],
        "count": 0
    }

    if online:
        if is_ip:
            network = {
                "lookup_requested": True,
                "status": "not_required",
                "addresses": [host],
                "count": 1
            }
        else:
            network = _dns_lookup(host)
            network["lookup_requested"] = True

    # -----------------------------------------------------
    # URL structure metadata
    # -----------------------------------------------------

    structure = {
        "original_url": target,
        "scheme": scheme,
        "host": host,
        "registered_domain": registered_domain,
        "subdomain": subdomain,
        "port": port,
        "path": path,
        "query": query,
        "fragment": fragment,
        "url_length": len(target),
        "is_ip_address": is_ip,
        "ip_type": ip_type,
        "has_query": bool(query),
        "has_fragment": bool(fragment),
        "has_credentials_syntax": "@" in parsed.netloc
    }

    # -----------------------------------------------------
    # Lexical metrics
    # -----------------------------------------------------

    lexical_metrics = {
        "url_length": len(target),
        "hostname_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "subdomain_count": len(subdomain.split(".")) if subdomain else 0,
        "digit_count": sum(char.isdigit() for char in target),
        "special_character_count": sum(
            not char.isalnum() for char in target
        ),
        "hyphen_count": host.count("-"),
        "matched_suspicious_keywords": len(matched_keywords),
        "is_ip_address": is_ip,
        "uses_https": scheme == "https"
    }

    # -----------------------------------------------------
    # Final result
    # -----------------------------------------------------

    result = {
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "target": target,

        "risk_level": risk_level,
        "risk_score": risk_score,

        "structure": structure,

        "risk_breakdown": breakdown,

        "lexical_metrics": lexical_metrics,

        "indicators": sorted(
            indicators,
            key=lambda item: item["points"],
            reverse=True
        ),

        "recommendations": recommendations,

        "network": network,

        "note": (
            "Heuristic triage only. "
            "No reputation verdict, webpage fetch, or redirect "
            "verification is performed. DNS resolution, when enabled, "
            "provides transient network evidence only. "
            "A low score does not establish that a URL is safe."
        )
    }

    return result


# ---------------------------------------------------------
# Module self-test
# ---------------------------------------------------------

if __name__ == "__main__":

    test_url = "https://example.com/account/verify"

    report = analyze_url(test_url, online=False)

    import json

    print(json.dumps(report, indent=4))
