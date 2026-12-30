"""
wayback_recon.py
-----------------
Pulls historically archived URLs for a domain from the Internet Archive's
Wayback Machine CDX API. Useful for finding forgotten endpoints, old
admin panels, legacy OT/IT vendor portals, exposed config/backup files
that were once crawled, etc. Purely a read against archive.org's public API.
"""
import requests


def get_historical_urls(domain: str, limit: int = 500, timeout: int = 20):
    url = "https://web.archive.org/cdx/search/cdx"
    params = {
        "url": f"*.{domain}/*",
        "output": "json",
        "collapse": "urlkey",
        "limit": limit,
        "fl": "original,timestamp,statuscode,mimetype",
    }
    try:
        resp = requests.get(url, params=params, timeout=timeout,
                             headers={"User-Agent": "osint-vapt-recon/1.0"})
        resp.raise_for_status()
        data = resp.json()
        if not data:
            return {"domain": domain, "count": 0, "urls": [], "error": None}

        header, *rows = data
        urls = [dict(zip(header, row)) for row in rows]

        # Flag potentially sensitive historical paths
        sensitive_keywords = [
            "admin", "login", "config", ".env", "backup", ".sql", "hmi",
            "scada", "plc", "vpn", "remote", "portal", "api/", ".git",
            "credentials", "password",
        ]
        flagged = [u for u in urls if any(kw in u["original"].lower() for kw in sensitive_keywords)]

        return {
            "domain": domain,
            "count": len(urls),
            "urls": urls,
            "flagged_sensitive_paths": flagged,
            "error": None,
        }
    except Exception as e:
        return {"domain": domain, "count": 0, "urls": [], "flagged_sensitive_paths": [], "error": str(e)}
