"""Passive Shodan index lookups with per-host pacing and structured errors."""
import logging
import time
import shodan

from .http_client import pace
from .ics_signatures import SHODAN_ICS_QUERY_TEMPLATES, SHODAN_IT_QUERY_TEMPLATES, classify_port

LOG = logging.getLogger("osint.shodan")
_SEARCH_CACHE = {}
_CACHE_TTL = 120


def run_shodan_recon(target: str, api_key: str, is_ip: bool = False):
    if not api_key:
        return {"target": target, "is_ip": is_ip, "error": "No Shodan API key configured.", "it_hosts": [], "ot_hosts": []}
    api = shodan.Shodan(api_key)
    it_hosts, ot_hosts, errors = {}, {}, []

    def process(bucket, match):
        ip, port = match.get("ip_str"), match.get("port")
        if not ip or port is None:
            return
        entry = bucket.setdefault(ip, {"ip": ip, "hostnames": match.get("hostnames", []),
            "org": match.get("org"), "open_ports": set(), "banners": []})
        entry["open_ports"].add(port)
        banner = {"port": port, "product": match.get("product"), "version": match.get("version"), "firmware": match.get("firmware"),
            "transport": match.get("transport"), "data_snippet": (match.get("data") or "")[:300]}
        classification = classify_port(port)
        if classification:
            banner.update(ics_protocol=classification[0], likely_asset_type=classification[1], risk_note=classification[2])
        entry["banners"].append(banner)

    def search(query, bucket):
        cache_key = (api_key, query)
        cached = _SEARCH_CACHE.get(cache_key)
        if cached and time.monotonic() - cached[0] < _CACHE_TTL:
            result = cached[1]
            LOG.debug("Shodan cache hit query=%s", query)
        else:
            result = None
            for attempt in range(3):
                try:
                    pace("api.shodan.io", 1.0)
                    result = api.search(query)
                    _SEARCH_CACHE[cache_key] = (time.monotonic(), result)
                    break
                except shodan.APIError as exc:
                    transient = any(token in str(exc).lower() for token in
                                    ("rate limit", "temporarily unavailable", "503", "429"))
                    if not transient or attempt == 2:
                        LOG.exception("Shodan query failed query=%s", query)
                        errors.append(f"Shodan query {query!r}: {type(exc).__name__}: {exc}")
                        return
                    time.sleep(0.5 * (2 ** attempt))
                except Exception as exc:
                    LOG.exception("Shodan transport failed query=%s", query)
                    errors.append(f"Shodan query {query!r}: {type(exc).__name__}: {exc}")
                    return
        for match in result.get("matches", []):
            process(bucket, match)

    if is_ip:
        query = f"host:{target}"
        search(query, it_hosts)
        for ip, entry in it_hosts.items():
            if any(b.get("ics_protocol") for b in entry["banners"]):
                ot_hosts[ip] = {**entry, "open_ports": set(entry["open_ports"]), "banners": list(entry["banners"])}
    else:
        for template in SHODAN_IT_QUERY_TEMPLATES:
            search(template.format(domain=target), it_hosts)
        for template in SHODAN_ICS_QUERY_TEMPLATES:
            search(template.format(domain=target), ot_hosts)

    def finalize(bucket):
        return [{**entry, "open_ports": sorted(entry["open_ports"])} for entry in bucket.values()]

    return {"target": target, "is_ip": is_ip, "it_hosts": finalize(it_hosts),
            "ot_hosts": finalize(ot_hosts), "errors": errors, "error": None}
