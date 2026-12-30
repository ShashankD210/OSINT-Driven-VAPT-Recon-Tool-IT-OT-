"""Passive Wayback CDX lookup with shared retries, caching and source logging."""
import logging
from .http_client import get

LOG = logging.getLogger("osint.wayback")


def get_historical_urls(domain: str, limit: int = 500, timeout: int = 20):
    params = {"url": f"*.{domain}/*", "output": "json", "collapse": "urlkey",
              "limit": limit, "fl": "original,timestamp,statuscode,mimetype"}
    try:
        response = get("https://web.archive.org/cdx/search/cdx", params=params,
                       timeout=timeout, cache_ttl=900, min_interval=1.0,
                       headers={"User-Agent": "osint-vapt-recon/1.0"})
        data = response.json()
        if not data:
            return {"domain": domain, "count": 0, "urls": [], "flagged_sensitive_paths": [], "error": None}
        header, *rows = data
        urls = [dict(zip(header, row)) for row in rows]
        keywords = ("admin", "login", "config", ".env", "backup", ".sql", "hmi",
                    "scada", "plc", "vpn", "remote", "portal", "api/", ".git",
                    "credentials", "password")
        flagged = [item for item in urls if any(k in item.get("original", "").lower() for k in keywords)]
        return {"domain": domain, "count": len(urls), "urls": urls,
                "flagged_sensitive_paths": flagged, "error": None}
    except Exception as exc:
        LOG.exception("Wayback lookup failed domain=%s", domain)
        return {"domain": domain, "count": 0, "urls": [], "flagged_sensitive_paths": [],
                "error": f"Wayback: {type(exc).__name__}: {exc}"}
