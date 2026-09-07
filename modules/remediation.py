"""
remediation.py
--------------
Provides protocol-specific hardening advice (merged from the legacy
IT.py RemediationAdvisor and the deepseek-generated OTUPTVScanner
recommendations) and high-level engagement recommendations based on
the overall findings footprint.

Like every other module, this only produces *advisory* guidance from
OSINT data already collected -- it never connects to or probes a
target device.
"""

# protocol key -> hardening advice
REMEDIATION_ADVICE = {
    "Modbus": (
        "Restrict port 502 via firewall; implement Modbus Security "
        "(TCP/IP Secure) or strict IP whitelisting. Never expose Modbus "
        "directly to the internet."
    ),
    "Siemens S7": (
        "Disable unneeded S7 communication functions; isolate Purdue "
        "Level 1/Level 2 zones behind an industrial firewall. Use S7 "
        "authentication where available."
    ),
    "S7comm": (
        "Disable unneeded S7 communication functions; isolate Purdue "
        "Level 1/Level 2 zones behind an industrial firewall. Use S7 "
        "authentication where available."
    ),
    "BACnet": (
        "Disable BACnet/IP (47808) on public-facing interfaces; enforce "
        "dedicated VPN tunnels for remote building-engineering access."
    ),
    "DNP3": (
        "Use DNP3 Secure Authentication (SA), network segmentation, and "
        "monitoring for anomalous traffic."
    ),
    "EtherNet/IP": (
        "Disable CIP messaging on external interfaces; implement secure "
        "industrial zones and conduits."
    ),
    "IEC 60870-5-104": (
        "Implement IEC 62351 security, network segmentation, and strict "
        "access control for telecontrol links."
    ),
    "OPC UA": (
        "Disable anonymous authentication on OPC UA servers; enforce "
        "TLS/PKI certificate-based security and least-privilege access."
    ),
    "PROFINET": (
        "Disable PROFINET discovery (DCP/IOAMC) on external interfaces; "
        "apply network segmentation at the cell/zone level."
    ),
    "CoDeSys": (
        "Upgrade to a CoDeSys version with authentication; restrict "
        "port 2455 to the local control network only."
    ),
    "Niagara Fox": (
        "Upgrade the Tridium Niagara Framework; enforce strong "
        "authentication and TLS for all remote access."
    ),
    "TriStation": (
        "Safety-critical; treat internet exposure as critical-severity. "
        "Isolate SIS networks, disable internet access, and audit "
        "engineering-station access."
    ),
    "Beckhoff ADS": (
        "Restrict ADS port 47807/47808 to the automation network; "
        "enable authentication on TwinCAT targets."
    ),
    "Moxa": (
        "Disable Moxa NPort web management on public interfaces; "
        "change default credentials and use VPN for remote access."
    ),
    "OMRON FINS": (
        "Restrict FINS port 9600 to the PLC network; disable remote "
        "FINS routing on public-facing devices."
    ),
    "PCWorx": (
        "Patch Phoenix Contact PCWorx firmware; restrict management "
        "interfaces to the engineering VLAN."
    ),
    "Red Lion Crimson": (
        "Disable Crimson web configurator on public interfaces; update "
        "firmware and enforce strong credentials."
    ),
    "GE Fanuc": (
        "Restrict GE SRTP (port 5006) to the control network; patch "
        "known firmware vulnerabilities."
    ),
    "HART-IP": (
        "Segment HART-IP gateways; enforce authentication and encrypt "
        "fieldbus traffic where supported."
    ),
    "iFIX": (
        "Restrict Proficy iFIX HMI access to the operator VLAN; "
        "disable public-facing web consoles."
    ),
}

# General IT-exposure advice keyed by common internet-facing service
IT_REMEDIATION_ADVICE = {
    "Telnet": (
        "Telnet transmits credentials in cleartext. Disable it and use "
        "SSH/SFTP for all remote access."
    ),
    "FTP": (
        "FTP transmits credentials and data in cleartext. Disable it and "
        "use SFTP/FTPS instead."
    ),
    "SMB": (
        "Patch systems, disable SMBv1, and restrict SMB access with "
        "firewall rules."
    ),
    "RDP": (
        "Use VPN for RDP access, enable NLA, and implement account "
        "lockout policies."
    ),
    "HTTP": (
        "Enforce HTTPS (redirect HTTP->HTTPS); implement HSTS; patch "
        "known web vulnerabilities."
    ),
    "HTTPS": (
        "Ensure valid TLS certificates; disable legacy protocols "
        "(TLS 1.0/1.1); enforce HSTS."
    ),
    "SNMP": (
        "Use SNMPv3 with authentication and encryption; restrict access "
        "or disable if not needed."
    ),
}


def generate_advice(protocol):
    """
    Return hardening advice for a given protocol/asset string.

    Matches against protocol-name prefixes in REMEDIATION_ADVICE first;
    falls back to a generic network-segmentation baseline.
    """
    if not protocol:
        return (
            "Implement network segmentation, disable legacy cleartext "
            "services, and enforce zero-trust access."
        )
    for key, advice in REMEDIATION_ADVICE.items():
        if key.lower() in protocol.lower():
            return advice
    return (
        "Implement network segmentation, disable legacy cleartext "
        "services, and enforce zero-trust access."
    )


def generate_it_advice(service_name):
    """Return hardening advice for a common IT service."""
    if not service_name:
        return ""
    for key, advice in IT_REMEDIATION_ADVICE.items():
        if key.lower() in service_name.lower():
            return advice
    return ""


def generate_recommendations(findings):
    """
    Produce a prioritized list of high-level recommendations based on
    the overall findings footprint.
    """
    recs = []

    shodan_data = findings.get("shodan", {})
    censys_data = findings.get("censys", {})
    wayback = findings.get("wayback", {})

    has_exposed_services = bool(
        shodan_data.get("it_hosts") or censys_data.get("hosts")
    )
    has_ics = bool(shodan_data.get("ot_hosts"))
    has_flagged_paths = bool(wayback.get("flagged_sensitive_paths"))

    if has_exposed_services:
        recs.append({
            "priority": "HIGH",
            "category": "Network Segmentation",
            "recommendation": (
                "Implement proper network segmentation between IT and OT "
                "networks. Use firewalls and DMZs for OT systems."
            ),
        })

    if has_ics:
        recs.append({
            "priority": "HIGH",
            "category": "Protocol Security",
            "recommendation": (
                "Secure industrial protocols using authentication and "
                "encryption where available. Monitor for anomalous "
                "protocol traffic."
            ),
        })

    if has_flagged_paths:
        recs.append({
            "priority": "HIGH",
            "category": "Legacy Exposure",
            "recommendation": (
                "Review and remove flagged legacy/sensitive archived paths "
                "from the Wayback Machine and current infrastructure."
            ),
        })

    if _has_legacy_protocols(findings):
        recs.append({
            "priority": "HIGH",
            "category": "Legacy Protocols",
            "recommendation": (
                "Disable legacy protocols (Telnet, FTP) and replace with "
                "secure alternatives (SSH, SFTP)."
            ),
        })

    recs.append({
        "priority": "MEDIUM",
        "category": "Monitoring",
        "recommendation": (
            "Implement continuous monitoring and intrusion detection "
            "systems designed for OT/ICS environments."
        ),
    })

    recs.append({
        "priority": "MEDIUM",
        "category": "Patch Management",
        "recommendation": (
            "Establish a regular patch management program for OT systems, "
            "considering operational constraints."
        ),
    })

    recs.append({
        "priority": "MEDIUM",
        "category": "Access Control",
        "recommendation": (
            "Implement strong authentication and role-based access control "
            "for all OT systems."
        ),
    })

    return recs


def _has_legacy_protocols(findings):
    """Check whether any Telnet/FTP legacy services appear in findings."""
    for host in findings.get("shodan", {}).get("it_hosts", []):
        for banner in host.get("banners", []):
            name = (banner.get("product") or "").lower()
            if "telnet" in name or "ftp" in name:
                return True
    return False
