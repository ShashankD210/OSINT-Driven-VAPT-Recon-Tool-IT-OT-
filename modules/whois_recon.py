"""
whois_recon.py
--------------
Passive WHOIS lookups for registrar, registration dates, and (where not
redacted by GDPR/privacy proxies) organizational contact info. This is
purely a lookup against public registry data.
"""
import whois as whois_lib


def get_whois(domain: str):
    try:
        w = whois_lib.whois(domain)
        return {
            "domain": domain,
            "registrar": _first(w.get("registrar")),
            "creation_date": _stringify(w.get("creation_date")),
            "expiration_date": _stringify(w.get("expiration_date")),
            "updated_date": _stringify(w.get("updated_date")),
            "name_servers": _list(w.get("name_servers")),
            "org": _first(w.get("org")),
            "country": _first(w.get("country")),
            "emails": _list(w.get("emails")),
            "error": None,
        }
    except Exception as e:
        return {"domain": domain, "error": str(e)}


def _first(value):
    if isinstance(value, list) and value:
        return value[0]
    return value


def _list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _stringify(value):
    if isinstance(value, list) and value:
        value = value[0]
    return str(value) if value else None
