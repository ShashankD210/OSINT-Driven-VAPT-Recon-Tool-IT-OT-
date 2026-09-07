"""
censys_recon.py
-----------------
Queries the Censys Search API (existing internet-wide scan index) for
hosts associated with a domain, as a cross-check / supplement to Shodan.
Requires Censys API ID + Secret.
"""
import requests
from .ics_signatures import classify_port

CENSYS_HOSTS_URL = "https://search.censys.io/api/v2/hosts/search"


def run_censys_recon(target: str, api_id: str, api_secret: str, is_ip: bool = False, per_page: int = 50, timeout: int = 20):
    if not api_id or not api_secret:
        return {"target": target, "is_ip": is_ip, "error": "No Censys API credentials configured.", "hosts": []}

    if is_ip:
        query = f"ip:{target}"
    else:
        query = f"services.tls.certificates.leaf_data.names: {target} or dns.names: {target}"
    params = {"q": query, "per_page": per_page}

    try:
        resp = requests.get(
            CENSYS_HOSTS_URL,
            params=params,
            auth=(api_id, api_secret),
            timeout=timeout,
            headers={"User-Agent": "osint-vapt-recon/1.0"},
        )
        resp.raise_for_status()
        data = resp.json()
        hits = data.get("result", {}).get("hits", [])

        hosts = []
        for hit in hits:
            ip = hit.get("ip")
            services = hit.get("services", [])
            ports = [s.get("port") for s in services if s.get("port") is not None]
            host_entry = {
                "ip": ip,
                "location": hit.get("location", {}).get("country"),
                "autonomous_system": hit.get("autonomous_system", {}).get("name"),
                "open_ports": sorted(set(ports)),
                "services": [],
            }
            for s in services:
                port = s.get("port")
                classification = classify_port(port)
                svc = {
                    "port": port,
                    "protocol": s.get("service_name") or s.get("transport_protocol"),
                }
                if classification:
                    svc["ics_protocol"] = classification[0]
                    svc["likely_asset_type"] = classification[1]
                    svc["risk_note"] = classification[2]
                host_entry["services"].append(svc)
            hosts.append(host_entry)

        return {"target": target, "is_ip": is_ip, "hosts": hosts, "error": None}
    except Exception as e:
        return {"target": target, "is_ip": is_ip, "hosts": [], "error": str(e)}
