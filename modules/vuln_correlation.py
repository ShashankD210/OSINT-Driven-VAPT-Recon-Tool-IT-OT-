"""Conservative passive CVE correlation: require product and version/firmware evidence."""
import re

# Explicit product/version rules; protocol-only detections are never CVE matches.
# Bounds are inclusive lower / exclusive upper and require vendor-advisory validation.
PRODUCT_CVE_RULES = [
    {"vendor": "phoenix contact", "product": "pcworx", "cve": "CVE-2019-12815",
     "min_version": "1.0", "max_version": "1.9", "risk": "High",
     "desc": "PCWorx product/version candidate; verify affected firmware against the vendor advisory."},
    {"vendor": "codesys", "product": "codesys", "cve": "CVE-2019-14339",
     "min_version": "3.0", "max_version": "3.5", "risk": "Critical",
     "desc": "CoDeSys product/version candidate; verify runtime build and vendor advisory."},
]


def _version_tuple(value):
    match = re.search(r"(?<!\d)(\d+(?:\.\d+){1,3})", str(value or ""))
    return tuple(int(part) for part in match.group(1).split(".")) if match else None


def _version_in_range(version, minimum, maximum):
    current, low, high = map(_version_tuple, (version, minimum, maximum))
    if not current or not low or not high:
        return False
    width = max(len(current), len(low), len(high))
    pad = lambda value: value + (0,) * (width - len(value))
    return pad(low) <= pad(current) < pad(high)


def correlate(product="", version="", firmware="", banner="", protocol=""):
    """Require product identity and a version found in version or firmware evidence."""
    text = " ".join(str(v or "") for v in (product, banner)).lower()
    observed = version if _version_tuple(version) else firmware
    matches = []
    for rule in PRODUCT_CVE_RULES:
        if rule["vendor"] in text and rule["product"] in text and _version_in_range(
                observed, rule["min_version"], rule["max_version"]):
            matches.append({"cve": rule["cve"], "risk": rule["risk"], "desc": rule["desc"],
                "matched_via": "vendor_product_version_firmware", "vendor": rule["vendor"],
                "product": rule["product"], "observed_version": observed,
                "firmware_evidence": firmware or None,
                "confidence": "candidate_requires_vendor_advisory_validation"})
    return matches


def annotate_findings(findings):
    for host in findings.get("shodan", {}).get("it_hosts", []) + findings.get("shodan", {}).get("ot_hosts", []):
        for banner in host.get("banners", []):
            protocol = banner.get("ics_protocol", "")
            banner["vulnerabilities"] = correlate(
                product=banner.get("product", ""), version=banner.get("version", ""),
                firmware=banner.get("firmware", ""), banner=banner.get("data_snippet", ""),
                protocol=protocol)
            banner["protocol_cve_leads"] = ([{"protocol": protocol,
                "status": "unverified_protocol_association",
                "note": "Protocol identification alone does not establish product or firmware vulnerability."}]
                if protocol else [])
    for host in findings.get("censys", {}).get("hosts", []):
        for service in host.get("services", []):
            service["vulnerabilities"] = correlate(
                product=service.get("product", ""), version=service.get("version", ""),
                firmware=service.get("firmware", ""), banner=service.get("banner", ""),
                protocol=service.get("ics_protocol", ""))
    return findings
