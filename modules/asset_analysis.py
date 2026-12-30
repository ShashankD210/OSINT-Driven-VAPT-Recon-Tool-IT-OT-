"""Cross-source asset normalization, deduplication and explainable risk scoring."""
from collections import defaultdict


def _clean_ports(values):
    return sorted({int(p) for p in (values or []) if str(p).isdigit()})


def merge_assets(findings):
    """Merge Shodan and Censys observations by IP, retaining source provenance."""
    merged = {}
    shodan = findings.get("shodan", {})
    for category in ("it_hosts", "ot_hosts"):
        for host in shodan.get(category, []):
            ip = host.get("ip")
            if not ip:
                continue
            item = merged.setdefault(ip, {"ip": ip, "sources": [], "hostnames": [],
                "open_ports": [], "banners": [], "services": [], "categories": []})
            item["sources"].append("Shodan")
            item["categories"].append("OT/ICS" if category == "ot_hosts" else "IT")
            item["hostnames"].extend(host.get("hostnames", []) or [])
            item["open_ports"].extend(host.get("open_ports", []) or [])
            item["banners"].extend(host.get("banners", []) or [])
            item["org"] = item.get("org") or host.get("org")
    for host in findings.get("censys", {}).get("hosts", []):
        ip = host.get("ip")
        if not ip:
            continue
        item = merged.setdefault(ip, {"ip": ip, "sources": [], "hostnames": [],
            "open_ports": [], "banners": [], "services": [], "categories": []})
        item["sources"].append("Censys")
        item["open_ports"].extend(host.get("open_ports", []) or [])
        item["services"].extend(host.get("services", []) or [])
        item["org"] = item.get("org") or host.get("autonomous_system")
        if any(s.get("ics_protocol") for s in host.get("services", [])):
            item["categories"].append("OT/ICS")
        else:
            item["categories"].append("IT")
    output = []
    for item in merged.values():
        for key in ("sources", "hostnames", "categories"):
            item[key] = sorted(set(item[key]))
        item["open_ports"] = _clean_ports(item["open_ports"])
        # Stable service/banner deduplication while preserving original evidence.
        for key in ("banners", "services"):
            seen, unique = set(), []
            for value in item[key]:
                marker = repr(sorted(value.items())) if isinstance(value, dict) else repr(value)
                if marker not in seen:
                    seen.add(marker)
                    unique.append(value)
            item[key] = unique
        output.append(item)
    return sorted(output, key=lambda x: x["ip"])


def score_assets(findings):
    """A transparent triage score, not a compliance certification or exploitability verdict."""
    assets = merge_assets(findings)
    for asset in assets:
        score, reasons = 0, []
        if "OT/ICS" in asset["categories"]:
            score += 35
            reasons.append("OT/ICS service evidence (+35)")
        if any(p in (21, 23, 445, 3389) for p in asset["open_ports"]):
            score += 15
            reasons.append("legacy/high-impact remote service port (+15)")
        if any(p in (502, 102, 20000, 2404, 44818, 47808, 4840) for p in asset["open_ports"]):
            score += 20
            reasons.append("industrial control protocol port (+20)")
        if len(asset["sources"]) > 1:
            score += 10
            reasons.append("corroborated by multiple OSINT sources (+10)")
        if any(b.get("vulnerabilities") for b in asset["banners"]):
            score += 20
            reasons.append("product/version vulnerability candidate (+20)")
        asset["risk_score"] = min(score, 100)
        asset["risk_level"] = "Critical" if score >= 80 else "High" if score >= 55 else "Medium" if score >= 25 else "Low"
        asset["risk_reasons"] = reasons
        asset["risk_frameworks"] = ["IEC 62443 zone/conduit exposure triage", "NIST CSF 2.0: Identify/Protect"]
    return assets
