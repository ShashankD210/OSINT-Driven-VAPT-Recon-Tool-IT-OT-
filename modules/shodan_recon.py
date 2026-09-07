"""
shodan_recon.py
-----------------
Queries Shodan's existing internet-wide scan index for assets tied to a
target. This tool does NOT scan the target itself -- it only reads
results Shodan already collected via its own internet-wide scanning.
Requires a Shodan API key (set in config.yaml or SHODAN_API_KEY env var).

Covers both general IT exposure and OT/ICS protocol exposure. When the
target is a domain, template-based queries are used (hostname/ssl/http
lookups). When the target is an IP address, a direct ``host:<ip>`` lookup
is used instead so the same passive indexing works for both target types.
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
    it_hosts = {}
    ot_hosts = {}
    errors = []

    def _process_match(bucket, match):
        ip = match.get("ip_str")
        port = match.get("port")
        entry = bucket.setdefault(ip, {
            "ip": ip,
            "hostnames": match.get("hostnames", []),
            "org": match.get("org"),
            "open_ports": set(),
            "banners": [],
        })
        entry["open_ports"].add(port)
        banner = {
            "port": port,
            "product": match.get("product"),
            "version": match.get("version"),
            "transport": match.get("transport"),
            "data_snippet": (match.get("data") or "")[:300],
        }
        classification = classify_port(port)
        if classification:
            banner["ics_protocol"] = classification[0]
            banner["likely_asset_type"] = classification[1]
            banner["risk_note"] = classification[2]
        entry["banners"].append(banner)

    def run_queries(templates, bucket):
        for tmpl in templates:
            query = tmpl.format(domain=target)
            try:
                results = api.search(query)
                for match in results.get("matches", []):
                    _process_match(bucket, match)
            except shodan.APIError as e:
                errors.append(f"{query}: {e}")

    def run_single_query(query, bucket):
        try:
            results = api.search(query)
            for match in results.get("matches", []):
                _process_match(bucket, match)
        except shodan.APIError as e:
            errors.append(f"{query}: {e}")

    if is_ip:
        # For IP targets, query Shodan's host index directly so that both
        # IT and OT/ICS services are discovered from a single passive lookup.
        run_single_query(f"host:{target}", it_hosts)
        run_single_query(f"host:{target}", ot_hosts)
    else:
        run_queries(SHODAN_IT_QUERY_TEMPLATES, it_hosts)
        run_queries(SHODAN_ICS_QUERY_TEMPLATES, ot_hosts)

    # If the IP lookup returned OT/ICS protocols, also surface those hosts
    # in the OT bucket; if not, keep whatever was found in it_hosts.
    if is_ip and not ot_hosts:
        for ip, entry in it_hosts.items():
            for banner in entry["banners"]:
                if banner.get("ics_protocol"):
                    ot_hosts.setdefault(ip, entry)

    def finalize(bucket):
        out = []
        for entry in bucket.values():
            entry["open_ports"] = sorted(entry["open_ports"])
            out.append(entry)
        return out

    return {
        "target": target,
        "is_ip": is_ip,
        "it_hosts": finalize(it_hosts),
        "ot_hosts": finalize(ot_hosts),
        "errors": errors,
    }
