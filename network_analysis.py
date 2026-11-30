"""
ThreatNova Network Analysis Module

Defensive, bounded TCP connectivity checks for explicitly authorized
private or loopback hosts.

This module intentionally:
- accepts only a single private/loopback IP address
- requires explicit authorization confirmation
- accepts at most 24 explicitly selected TCP ports
- performs TCP connection checks only
- does not perform vulnerability scanning
- does not perform service exploitation
- does not perform banner grabbing
"""

import ipaddress
import socket
import time


# ---------------------------------------------------------------------------
# Common TCP port hints
# ---------------------------------------------------------------------------

COMMON_PORTS = {
    20: "FTP Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP Server",
    68: "DHCP Client",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    111: "RPCBind",
    123: "NTP",
    135: "Microsoft RPC",
    137: "NetBIOS Name Service",
    138: "NetBIOS Datagram",
    139: "NetBIOS Session",
    143: "IMAP",
    161: "SNMP",
    162: "SNMP Trap",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    514: "Syslog",
    587: "SMTP Submission",
    631: "IPP",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1433: "Microsoft SQL Server",
    1521: "Oracle Database",
    2049: "NFS",
    2375: "Docker",
    2376: "Docker TLS",
    3000: "Web/Application Service",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP Alternate",
    8080: "HTTP Alternate",
    8443: "HTTPS Alternate",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def _validate_target(target):
    """
    Validate that the supplied target is exactly one private or loopback
    IP address.

    Hostnames and public IP addresses are intentionally rejected.
    """

    target = str(target).strip()

    if not target:
        raise ValueError("Enter a private or loopback IP address.")

    try:
        ip = ipaddress.ip_address(target)
    except ValueError as exc:
        raise ValueError(
            "Target must be a valid IPv4 or IPv6 address. "
            "Hostnames are not accepted by this module."
        ) from exc

    if not (ip.is_private or ip.is_loopback):
        raise ValueError(
            "Only private or loopback IP addresses are permitted. "
            "Examples: 127.0.0.1, 192.168.1.10, 10.0.0.5."
        )

    return ip


def _parse_ports(ports):
    """
    Parse comma-separated TCP ports.

    A maximum of 24 explicitly selected ports is allowed.
    """

    if isinstance(ports, str):
        raw_ports = ports.split(",")

    elif isinstance(ports, (list, tuple, set)):
        raw_ports = list(ports)

    else:
        raise ValueError(
            "TCP ports must be supplied as a comma-separated list."
        )

    parsed_ports = []

    for raw_port in raw_ports:

        value = str(raw_port).strip()

        if not value:
            continue

        try:
            port = int(value)

        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"Invalid TCP port: {value!r}. "
                "Ports must be numbers from 1 to 65535."
            ) from exc

        if port < 1 or port > 65535:
            raise ValueError(
                f"TCP port {port} is outside the valid range "
                "of 1 to 65535."
            )

        if port not in parsed_ports:
            parsed_ports.append(port)

    if not parsed_ports:
        raise ValueError("Enter at least one TCP port.")

    if len(parsed_ports) > 24:
        raise ValueError(
            "A maximum of 24 explicitly selected TCP ports "
            "may be checked at one time."
        )

    return parsed_ports


# ---------------------------------------------------------------------------
# TCP connectivity check
# ---------------------------------------------------------------------------

def _check_tcp_port(ip, port, timeout=1.0):
    """
    Attempt one bounded TCP connection to the selected port.

    Returns:
        dict containing:
        - port
        - status
        - service_hint
        - elapsed_ms
    """

    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET

    sock = socket.socket(family, socket.SOCK_STREAM)

    sock.settimeout(timeout)

    started = time.perf_counter()

    status = "inconclusive"

    try:

        if ip.version == 6:
            address = (str(ip), port, 0, 0)
        else:
            address = (str(ip), port)

        result = sock.connect_ex(address)

        if result == 0:
            status = "open"

        else:
            status = "closed"

    except socket.timeout:
        status = "inconclusive"

    except OSError:
        status = "inconclusive"

    finally:

        elapsed_ms = round(
            (time.perf_counter() - started) * 1000,
            2
        )

        sock.close()

    return {
        "port": port,
        "status": status,
        "service_hint": COMMON_PORTS.get(
            port,
            "Unknown / unclassified"
        ),
        "elapsed_ms": elapsed_ms,
    }


# ---------------------------------------------------------------------------
# Public analysis function used by app_final.py
# ---------------------------------------------------------------------------

def analyze_network(
    target,
    ports,
    authorized=False,
    timeout=1.0,
):
    """
    Perform bounded TCP connectivity checks against an explicitly
    authorized private or loopback IP address.

    Parameters
    ----------
    target : str
        Private or loopback IPv4/IPv6 address.

    ports : str | list
        Explicit TCP ports to inspect. Maximum 24.

    authorized : bool
        Must be True before any network activity occurs.

    timeout : float
        Per-port TCP connection timeout.

    Returns
    -------
    dict
        JSON-serializable network evidence structure used directly by
        ThreatNova's Streamlit interface and Evidence Vault.
    """

    if not authorized:
        raise ValueError(
            "Authorization confirmation is required before performing "
            "network connectivity checks."
        )

    ip = _validate_target(target)

    selected_ports = _parse_ports(ports)

    try:
        timeout = float(timeout)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            "Connection timeout must be a number."
        ) from exc

    if timeout <= 0:
        raise ValueError(
            "Connection timeout must be greater than zero."
        )

    # Keep connection attempts bounded.
    timeout = min(timeout, 3.0)

    results = []

    for port in selected_ports:

        result = _check_tcp_port(
            ip,
            port,
            timeout=timeout,
        )

        results.append(result)

    open_count = sum(
        1
        for result in results
        if result["status"] == "open"
    )

    closed_count = sum(
        1
        for result in results
        if result["status"] == "closed"
    )

    inconclusive_count = sum(
        1
        for result in results
        if result["status"] == "inconclusive"
    )

    return {
        "target": str(ip),
        "ip_version": ip.version,
        "ports_checked": len(selected_ports),
        "open_count": open_count,
        "closed_count": closed_count,
        "inconclusive_count": inconclusive_count,
        "results": results,
        "note": (
            "Bounded TCP connectivity assessment of an explicitly "
            "authorized private or loopback host. Successful connections "
            "indicate TCP reachability only. Service names are port-based "
            "hints and are not verified service identities. Closed or "
            "inconclusive results do not establish that a host or service "
            "is secure."
        ),
    }


# ---------------------------------------------------------------------------
# Optional direct-module test
# ---------------------------------------------------------------------------

if __name__ == "__main__":

    result = analyze_network(
        "127.0.0.1",
        "22,80,443,445,3389,8080",
        authorized=True,
    )

    print(result)
