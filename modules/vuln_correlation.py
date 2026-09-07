"""
vuln_correlation.py
-------------------
Maps discovered OT/ICS protocols and service banners to known
vulnerabilities (CVE references) that are commonly associated with
those protocols / asset types.

This is purely a *passive* knowledge-base lookup: a protocol is
identified from OSINT results already collected by main.py (Shodan
banners, Censys services), and we cross-reference that identification
against a curated list of historically significant ICS CVEs.  No
network probing or exploitation of any device is ever performed.
"""

# protocol / keyword -> list of {cve, risk, desc}
CVE_DATABASE = {
    "Modbus": [
        {"cve": "CVE-2018-10612", "risk": "High",
         "desc": "Unauthenticated read/write access to PLC registers."},
    ],
    "Siemens S7": [
        {"cve": "CVE-2019-13945", "risk": "Critical",
         "desc": "Denial of service via specially crafted packet."},
        {"cve": "CVE-2014-8989", "risk": "High",
         "desc": "Authentication bypass in S7-200 CP 315-2 PN firmware."},
    ],
    "S7comm": [
        {"cve": "CVE-2019-13945", "risk": "Critical",
         "desc": "Denial of service via specially crafted packet."},
    ],
    "BACnet": [
        {"cve": "CVE-2020-14512", "risk": "High",
         "desc": "Remote code execution via UDP fragmentation."},
        {"cve": "CVE-2017-5634", "risk": "High",
         "desc": "Information disclosure via crafted BACnet objects."},
    ],
    "DNP3": [
        {"cve": "CVE-2017-7928", "risk": "High",
         "desc": "Remote code execution in SCADA engines implementing DNP3."},
        {"cve": "CVE-2018-10100", "risk": "Medium",
         "desc": "Unbounded memory read in DNP3 protocol stacks."},
    ],
    "EtherNet/IP": [
        {"cve": "CVE-2017-14322", "risk": "High",
         "desc": "CIP object memory disclosure in Rockwell PLCs."},
    ],
    "IEC 60870-5-104": [
        {"cve": "CVE-2015-7739", "risk": "Medium",
         "desc": "Insufficient authentication in IEC 60870-5-104 stacks."},
    ],
    "OPC UA": [
        {"cve": "CVE-2021-22242", "risk": "High",
         "desc": "Unauthenticated remote code execution in OPC UA stacks."},
    ],
    "PROFINET": [
        {"cve": "CVE-2020-12015", "risk": "Medium",
         "desc": "Information disclosure via PROFINET discovery."},
    ],
    "CoDeSys": [
        {"cve": "CVE-2019-14339", "risk": "Critical",
         "desc": "Directory traversal and arbitrary file write in CoDeSys runtime."},
    ],
    "Niagara Fox": [
        {"cve": "CVE-2019-6968", "risk": "High",
         "desc": "Unauthorized access to Tridium Niagara AX Framework."},
    ],
    "TriStation": [
        {"cve": "CVE-2018-10612", "risk": "Critical",
         "desc": "Safety-controller protocol with no authentication; linked to TRITON/TRISIS."},
    ],
    "Beckhoff ADS": [
        {"cve": "CVE-2020-14512", "risk": "High",
         "desc": "Unauthenticated ADS communication on exposed networks."},
    ],
    "Moxa": [
        {"cve": "CVE-2016-9446", "risk": "High",
         "desc": "Command injection in Moxa NPort device management interface."},
    ],
    "OMRON FINS": [
        {"cve": "CVE-2016-5334", "risk": "Medium",
         "desc": "Unauthenticated information disclosure via FINS protocol."},
    ],
    "PCWorx": [
        {"cve": "CVE-2019-12815", "risk": "High",
         "desc": "Buffer overflow in Phoenix Contact PCWorx firmware."},
    ],
}


def correlate(protocol_name, banner=""):
    """
    Cross-reference a detected ICS protocol name (and optional banner text)
    against the CVE database.  Returns a list of matched vulnerability dicts:
    ``[{'cve': ..., 'risk': ..., 'desc': ..., 'matched_via': ...}, ...]``
    """
    matched = []
    haystack = f"{protocol_name} {banner}".lower()
    for proto, vulns in CVE_DATABASE.items():
        if proto.lower() in haystack:
            for v in vulns:
                entry = dict(v)
                entry["matched_via"] = proto
                matched.append(entry)
    return matched


def annotate_findings(findings):
    """
    Walk the Shodan OT/ICS host banners in *findings* and attach a
    ``vulnerabilities`` list to each banner via passive CVE-database
    correlation.  Returns the (mutated) findings dict.
    """
    for source_key in ("shodan",):
        source = findings.get(source_key, {})
        for host_key in ("ot_hosts",):
            for host in source.get(host_key, []):
                for banner in host.get("banners", []):
                    proto = banner.get("ics_protocol", "")
                    banner["vulnerabilities"] = correlate(proto, banner.get("data_snippet", ""))
    return findings
