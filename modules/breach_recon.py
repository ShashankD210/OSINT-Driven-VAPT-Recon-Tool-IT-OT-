"""
breach_recon.py
-----------------
Two pieces of "human attack surface" OSINT commonly scoped into a VAPT
social-engineering / phishing-susceptibility assessment:

1. Domain-wide breach exposure via the Have I Been Pwned (HIBP) API
   (requires an HIBP API key -- this is a paid, rate-limited API).
2. Lightweight email-format harvesting from already-collected OSINT
   (Wayback pages, WHOIS registrant emails) -- no active scraping of
   social media or scanning of the target's mail servers is performed.

Only ever query breach data for domains/emails you are authorized to
assess -- HIBP itself requires domain-ownership verification for its
domain-search endpoint.
"""
import re
import requests

HIBP_DOMAIN_SEARCH_URL = "https://haveibeenpwned.com/api/v3/breacheddomain/{domain}"
EMAIL_REGEX = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")


def check_hibp_domain(domain: str, api_key: str, timeout: int = 20):
    """
    NOTE: HIBP's domain-search endpoint requires the domain to be
    verified as owned by the API key holder. Use this only for domains
    you (or your authorized client) have verified in HIBP's dashboard.
    """
    if not api_key:
        return {"domain": domain, "error": "No HIBP API key configured.", "breached_accounts": []}

    try:
        resp = requests.get(
            HIBP_DOMAIN_SEARCH_URL.format(domain=domain),
            headers={"hibp-api-key": api_key, "User-Agent": "osint-vapt-recon/1.0"},
            timeout=timeout,
        )
        if resp.status_code == 200:
            return {"domain": domain, "breached_accounts": resp.json(), "error": None}
        elif resp.status_code == 403:
            return {"domain": domain, "breached_accounts": [],
                     "error": "403: domain not verified as owned by this HIBP API key."}
        elif resp.status_code == 404:
            return {"domain": domain, "breached_accounts": [], "error": None}
        else:
            return {"domain": domain, "breached_accounts": [], "error": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"domain": domain, "breached_accounts": [], "error": str(e)}


def harvest_emails_from_text_blobs(text_blobs):
    """Extract unique email addresses from a list of text blobs already
    collected by other modules (e.g. WHOIS output, page snippets)."""
    found = set()
    for blob in text_blobs:
        if not blob:
            continue
        for match in EMAIL_REGEX.findall(str(blob)):
            found.add(match.lower())
    return sorted(found)
