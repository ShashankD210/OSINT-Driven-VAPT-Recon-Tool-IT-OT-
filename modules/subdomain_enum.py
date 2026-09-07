"""
subdomain_enum.py
------------------
Passive subdomain discovery via Certificate Transparency logs (crt.sh).
No requests are sent to the target's own infrastructure -- only to the
public crt.sh service, which mirrors publicly-logged CT data.
"""
import requests
import time


def enumerate_subdomains(domain: str, timeout: int = 20, retries: int = 3):
    """
    Query crt.sh for certificates issued for *.domain and domain,
    returning a sorted, de-duplicated list of subdomains.
    """
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    subdomains = set()
    last_err = None

    for attempt in range(retries):
        try:
            resp = requests.get(url, timeout=timeout, headers={"User-Agent": "osint-vapt-recon/1.0"})
            if resp.status_code == 200 and resp.text.strip():
                data = resp.json()
                for entry in data:
                    name_value = entry.get("name_value", "")
                    for line in name_value.split("\n"):
                        line = line.strip().lower()
                        if line and domain in line and "*" not in line:
                            subdomains.add(line)
                return {
                    "domain": domain,
                    "source": "crt.sh (Certificate Transparency)",
                    "count": len(subdomains),
                    "subdomains": sorted(subdomains),
                    "error": None,
                }
            last_err = f"HTTP {resp.status_code}"
        except Exception as e:
            last_err = str(e)
        time.sleep(2 * (attempt + 1))

    return {
        "domain": domain,
        "source": "crt.sh (Certificate Transparency)",
        "count": 0,
        "subdomains": [],
        "error": f"Failed after {retries} attempts: {last_err}",
    }
