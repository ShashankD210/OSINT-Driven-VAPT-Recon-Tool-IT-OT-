"""
shodan_recon.py
----------------
Queries Shodan's existing internet-wide scan index; it never scans targets.
"""
import shodan
from .ics_signatures import (
    SHODAN_ICS_QUERY_TEMPLATES,
    SHODAN_IT_QUERY_TEMPLATES,
    classify_port,
)


def run_shodan_recon(target: str, api_key: str, is_ip: bool = False):
    if not api_key:
        return {"target": target, "is_ip": is_ip,
                "error": "No Shodan API key configured.", "it_hosts": [], "ot_hosts": []}

    api = shodan.Shodan(api_key)
    it_hosts, ot_hosts, errors = {}, {}, []

    def _process_match(bucket, match):
        ip = match.get("ip_str")
        port = match.get("port")
        if not ip or port is None:
            return
        entry = bucket.setdefault(ip, {
            "ip": ip, "hostnames": match.get("hostnames", []),
            "org": match.get("org"), "open_ports": set(), "banners": [],
        })
        entry["open_ports"].add(port)
        banner = {
            "port": port, "product": match.get("product"),
            "version": match.get("version"), "transport": match.get("transport"),
            "data_snippet": (match.get("data") or "")[:300],
        }
        classification = classify_port(port)
        if classification:
            banner["ics_protocol"], banner["likely_asset_type"], banner["risk_note"] = classification
        entry["banners"].append(banner)

    def run_queries(templates, bucket):
        for template in templates:
            query = template.format(domain=target)
            try:
                for match in api.search(query).get("matches", []):
                    _process_match(bucket, match)
            except shodan.APIError as exc:
                errors.append(f"{query}: {exc}")

    def finalize(bucket):
        output = []
        for entry in bucket.values():
            entry["open_ports"] = sorted(entry["open_ports"])
            output.append(entry)
        return output

    if is_ip:
        # One host-index lookup is enough; classify the same result set into
        # IT and OT views rather than issuing duplicate queries.
        query = f"host:{target}"
        try:
            for match in api.search(query).get("matches", []):
                _process_match(it_hosts, match)
        except shodan.APIError as exc:
            errors.append(f"{query}: {exc}")
        for ip, entry in it_hosts.items():
            if any(banner.get("ics_protocol") for banner in entry["banners"]):
                ot_hosts[ip] = {
                    **entry,
                    "open_ports": set(entry["open_ports"]),
                    "banners": list(entry["banners"]),
                }
    else:
        run_queries(SHODAN_IT_QUERY_TEMPLATES, it_hosts)
        run_queries(SHODAN_ICS_QUERY_TEMPLATES, ot_hosts)

    return {
        "target": target, "is_ip": is_ip,
        "it_hosts": finalize(it_hosts), "ot_hosts": finalize(ot_hosts),
        "errors": errors,
    }
