"""Passive Censys host-index lookup with normalized source-specific errors."""
import logging
from .http_client import get
from .ics_signatures import classify_port

LOG = logging.getLogger("osint.censys")
CENSYS_HOSTS_URL = "https://search.censys.io/api/v2/hosts/search"


def run_censys_recon(target: str, api_id: str, api_secret: str, is_ip: bool = False, per_page: int = 50, timeout: int = 20):
    if not api_id or not api_secret:
        return {"target": target, "is_ip": is_ip, "error": "No Censys API credentials configured.", "hosts": []}
    query = f"ip:{target}" if is_ip else f"services.tls.certificates.leaf_data.names: {target} or dns.names: {target}"
    try:
        response = get(CENSYS_HOSTS_URL, params={"q": query, "per_page": per_page},
            auth=(api_id, api_secret), timeout=timeout, cache_ttl=180, min_interval=1.0,
            headers={"User-Agent": "osint-vapt-recon/1.0"})
        hits = response.json().get("result", {}).get("hits", [])
        hosts = []
        for hit in hits:
            services = []
            for service in hit.get("services", []):
                port = service.get("port")
                software = service.get("software") or {}
                if isinstance(software, list):
                    software = software[0] if software else {}
                if not isinstance(software, dict):
                    software = {}
                item = {"port": port, "protocol": service.get("service_name") or service.get("transport_protocol"),
                        "product": software.get("product"), "version": software.get("version"), "firmware": software.get("firmware")}
                classification = classify_port(port)
                if classification:
                    item.update(ics_protocol=classification[0], likely_asset_type=classification[1], risk_note=classification[2])
                services.append(item)
            hosts.append({"ip": hit.get("ip"), "location": hit.get("location", {}).get("country"),
                "autonomous_system": hit.get("autonomous_system", {}).get("name"),
                "open_ports": sorted({s.get("port") for s in services if s.get("port") is not None}),
                "services": services})
        return {"target": target, "is_ip": is_ip, "hosts": hosts, "error": None}
    except Exception as exc:
        LOG.exception("Censys lookup failed target=%s", target)
        return {"target": target, "is_ip": is_ip, "hosts": [], "error": f"Censys: {type(exc).__name__}: {exc}"}
