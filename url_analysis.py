
"""
ThreatNova | URL Intelligence Engine

Static URL analysis with optional DNS resolution.
No page content is downloaded and no redirects are followed.
"""

import ipaddress
import re
import socket
from datetime import datetime, timezone
from urllib.parse import urlsplit, unquote

import tldextract


# Avoid downloading the public suffix list at runtime.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())


SUSPICIOUS_WORDS = {
    "login", "signin", "verify", "verification", "account",
    "secure", "security", "update", "password", "wallet",
    "banking", "confirm", "authenticate", "payment",
    "support", "recover", "reset", "credential"
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "click", "top", "work", "country",
    "gq", "tk", "ml", "cf", "ga"
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl",
    "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "shorturl.at", "rb.gy"
}

SUSPICIOUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1",
    ".js", ".vbs", ".hta", ".msi", ".jar"
}


def _indicator(severity, message, evidence, points):
    return {
        "severity": severity,
        "message": message,
        "evidence": str(evidence),
        "points": points
    }


def _risk_level(score):
    if score >= 55:
        return "HIGH"
    if score >= 28:
        return "MEDIUM"
    if score >= 10:
        return "LOW"
    return "MINIMAL"


def analyze_url(target, online=False):
    """
    Analyze URL structure and lexical indicators.

    Args:
        target: URL entered by the user.
        online: If True, perform DNS resolution only.

    Returns:
        Dictionary compatible with ThreatNova's display_url().
    """

    if not isinstance(target, str) or not target.strip():
        raise ValueError("Please enter a URL.")

    target = target.strip()

    if len(target) > 4096:
        raise ValueError("URL is too long. Maximum length is 4096 characters.")

    # Add a scheme if the user enters a bare domain.
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", target):
        target = "https://" + target

    try:
        parsed = urlsplit(target)
    except Exception as exc:
        raise ValueError("Invalid URL format.") from exc

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.hostname:
        raise ValueError("The URL must contain a valid hostname.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing embedded username or password are not supported.")

    try:
        host = parsed.hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("The hostname contains invalid international characters.") from exc

    if len(host) > 253:
        raise ValueError("Hostname is too long.")

    if not re.fullmatch(r"[a-z0-9.-]+", host):
        raise ValueError("Hostname contains invalid characters.")

    if ".." in host or host.startswith(".") or host.endswith("."):
        raise ValueError("Hostname format is invalid.")

    # Registered-domain and subdomain extraction.
    try:
        ipaddress.ip_address(host)
        is_ip = True
        registered_domain = host
        subdomain = ""
        suffix = ""
    except ValueError:
        is_ip = False
        extracted = _EXTRACT(host)

        registered_domain = extracted.top_domain_under_public_suffix

        if not registered_domain:
            registered_domain = host

        suffix = extracted.suffix
        subdomain = extracted.subdomain

    path = unquote(parsed.path or "/")
    query = parsed.query or ""
    fragment = parsed.fragment or ""
    full_url = parsed.geturl()

    # Risk categories.
    lexical_score = 0
    domain_score = 0
    navigation_score = 0
    indicators = []
    lexical_metrics = {}

    def add_signal(category, points, message, evidence):
        nonlocal lexical_score, domain_score, navigation_score

        if category == "lexical":
            lexical_score += points
        elif category == "domain":
            domain_score += points
        else:
            navigation_score += points

        severity = (
            "HIGH" if points >= 15
            else "MEDIUM" if points >= 8
            else "LOW"
        )

        indicators.append(
            _indicator(severity, message, evidence, points)
        )

    # 1. URL length.
    url_length = len(full_url)
    lexical_metrics["url_length"] = url_length

    if url_length > 200:
        add_signal(
            "lexical", 12,
            "URL is unusually long.",
            f"{url_length} characters"
        )
    elif url_length > 100:
        add_signal(
            "lexical", 6,
            "URL length is above typical browsing patterns.",
            f"{url_length} characters"
        )

    # 2. IP address used instead of a domain.
    if is_ip:
        add_signal(
            "domain", 15,
            "URL uses a direct IP address instead of a domain name.",
            host
        )

    # 3. Suspicious keywords.
    lowered_url = full_url.lower()
    matched_words = sorted(
        word for word in SUSPICIOUS_WORDS
        if re.search(r"(?<![a-z])" + re.escape(word) + r"(?![a-z])", lowered_url)
    )

    lexical_metrics["suspicious_keyword_count"] = len(matched_words)
    lexical_metrics["suspicious_keywords"] = ", ".join(matched_words) or "None"

    if matched_words:
        points = min(18, len(matched_words) * 5)
        add_signal(
            "lexical", points,
            "URL contains words commonly associated with account or credential workflows.",
            ", ".join(matched_words)
        )

    # 4. Hyphen-heavy hostname.
    hyphen_count = host.count("-")
    lexical_metrics["hostname_hyphen_count"] = hyphen_count

    if hyphen_count >= 3:
        add_signal(
            "domain", 10,
            "Hostname contains an unusually high number of hyphens.",
            f"{hyphen_count} hyphens"
        )
    elif hyphen_count == 2:
        add_signal(
            "domain", 5,
            "Hostname contains multiple hyphens.",
            f"{hyphen_count} hyphens"
        )

    # 5. Excessive subdomain depth.
    subdomain_depth = len(subdomain.split(".")) if subdomain else 0
    lexical_metrics["subdomain_depth"] = subdomain_depth

    if subdomain_depth >= 4:
        add_signal(
            "domain", 12,
            "Hostname has an unusually deep subdomain structure.",
            subdomain
        )
    elif subdomain_depth >= 2:
        add_signal(
            "domain", 6,
            "Hostname contains multiple subdomain levels.",
            subdomain
        )

    # 6. Suspicious top-level domains.
    if suffix:
        tld = suffix.split(".")[-1].lower()
        lexical_metrics["top_level_domain"] = tld

        if tld in SUSPICIOUS_TLDS:
            add_signal(
                "domain", 10,
                "Domain uses a top-level domain frequently associated with abuse in some contexts.",
                "." + tld
            )
    else:
        lexical_metrics["top_level_domain"] = "Unknown"

    # 7. URL shortener.
    if registered_domain.lower() in SHORTENER_DOMAINS:
        add_signal(
            "navigation", 12,
            "URL uses a known URL-shortening service.",
            registered_domain
        )

    # 8. HTTP instead of HTTPS.
    if parsed.scheme.lower() == "http":
        add_signal(
            "navigation", 10,
            "URL uses unencrypted HTTP rather than HTTPS.",
            "Scheme: HTTP"
        )

    # 9. At-symbol or encoded characters.
    if "@" in target:
        add_signal(
            "navigation", 10,
            "URL contains an at-symbol that can make URL interpretation confusing.",
            "At-symbol detected"
        )

    encoded_count = len(re.findall(r"%[0-9a-fA-F]{2}", target))
    lexical_metrics["encoded_character_count"] = encoded_count

    if encoded_count >= 8:
        add_signal(
            "lexical", 8,
            "URL contains extensive percent-encoded characters.",
            f"{encoded_count} encoded sequences"
        )

    # 10. Multiple numeric sequences in hostname.
    numeric_groups = re.findall(r"\d+", host)
    lexical_metrics["numeric_group_count"] = len(numeric_groups)

    if len(numeric_groups) >= 4 and not is_ip:
        add_signal(
            "domain", 7,
            "Hostname contains multiple numeric sequences.",
            ", ".join(numeric_groups)
        )

    # 11. Executable or script-like path extension.
    path_lower = path.lower()

    if any(path_lower.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
        add_signal(
            "navigation", 12,
            "URL path ends with an executable or script-related extension.",
            path
        )

    # 12. Excessive query parameters.
    query_count = len([x for x in query.split("&") if x]) if query else 0
    lexical_metrics["query_parameter_count"] = query_count

    if query_count >= 10:
        add_signal(
            "lexical", 8,
            "URL contains an unusually large number of query parameters.",
            f"{query_count} parameters"
        )

    # 13. Fragment presence.
    lexical_metrics["has_fragment"] = bool(fragment)

    # Keep category contributions within a bounded score.
    raw_breakdown = {
        "Lexical": lexical_score,
        "Domain": domain_score,
        "Navigation": navigation_score
    }

    raw_total = sum(raw_breakdown.values())
    risk_score = min(89, raw_total)

    # Scale category contributions to match the final score.
    if raw_total:
        risk_breakdown = {
            key: round(value * risk_score / raw_total)
            for key, value in raw_breakdown.items()
        }

        difference = risk_score - sum(risk_breakdown.values())
        if difference:
            largest = max(risk_breakdown, key=risk_breakdown.get)
            risk_breakdown[largest] += difference
    else:
        risk_breakdown = {
            "Lexical": 0,
            "Domain": 0,
            "Navigation": 0
        }

    # Optional DNS resolution.
    network = {
        "dns_requested": bool(online),
        "dns_status": "Not requested",
        "resolved_addresses": [],
        "hostname": host
    }

    if online:
        try:
            results = socket.getaddrinfo(
                host,
                None,
                type=socket.SOCK_STREAM
            )

            addresses = sorted({
                item[4][0] for item in results
            })

            network["resolved_addresses"] = addresses
            network["dns_status"] = (
                "Resolved" if addresses else "No addresses returned"
            )

        except socket.gaierror as exc:
            network["dns_status"] = "Resolution failed"
            network["dns_error"] = str(exc)

        except OSError as exc:
            network["dns_status"] = "DNS lookup error"
            network["dns_error"] = str(exc)

    structure = {
        "scheme": parsed.scheme.lower(),
        "host": host,
        "registered_domain": registered_domain,
        "subdomain": subdomain,
        "suffix": suffix,
        "port": parsed.port,
        "path": path,
        "query": query,
        "fragment": fragment,
        "url_length": url_length,
        "is_ip_address": is_ip,
        "has_username": False,
        "has_password": False
    }

    recommendations = [
        "Verify the registered domain independently before entering credentials.",
        "Do not download files or open unexpected links from untrusted sources.",
        "Check the domain through trusted threat-intelligence services if further verification is required."
    ]

    if online:
        recommendations.append(
            "Review DNS resolution results as supporting evidence; DNS resolution alone does not establish trust."
        )

    if not indicators:
        recommendations.append(
            "No configured lexical indicators were triggered. This does not prove that the URL is safe."
        )

    return {
        "target": full_url,
        "analysed_at": datetime.now(timezone.utc).isoformat(),
        "risk_level": _risk_level(risk_score),
        "risk_score": risk_score,
        "risk_breakdown": risk_breakdown,
        "lexical_metrics": lexical_metrics,
        "indicators": indicators,
        "recommendations": recommendations,
        "structure": structure,
        "network": network,
        "note": (
            "Static URL analysis only. This module does not fetch website content, "
            "follow redirects, verify TLS certificates, or query threat reputation. "
            "A low score is not proof that a URL is safe."
        )
    }
