"""HIBP domain lookup and local email extraction from collected OSINT text."""
import logging
import re
from .http_client import get

LOG = logging.getLogger("osint.hibp")
HIBP_DOMAIN_SEARCH_URL = "https://haveibeenpwned.com/api/v3/breacheddomain/{domain}"
EMAIL_REGEX = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")


def check_hibp_domain(domain: str, api_key: str, timeout: int = 20):
    if not api_key:
        return {"domain": domain, "error": "No HIBP API key configured.", "breached_accounts": []}
    try:
        response = get(HIBP_DOMAIN_SEARCH_URL.format(domain=domain),
            headers={"hibp-api-key": api_key, "User-Agent": "osint-vapt-recon/1.0"},
            timeout=timeout, cache_ttl=300, min_interval=1.5)
        return {"domain": domain, "breached_accounts": response.json(), "error": None}
    except Exception as exc:
        status = getattr(getattr(exc, "response", None), "status_code", None)
        if status == 404:
            return {"domain": domain, "breached_accounts": [], "error": None}
        message = "domain not verified for this HIBP key" if status == 403 else f"{type(exc).__name__}: {exc}"
        LOG.exception("HIBP lookup failed domain=%s", domain)
        return {"domain": domain, "breached_accounts": [], "error": f"HIBP: {message}"}


def harvest_emails_from_text_blobs(text_blobs):
    found = set()
    for blob in text_blobs:
        if blob:
            found.update(match.lower() for match in EMAIL_REGEX.findall(str(blob)))
    return sorted(found)
