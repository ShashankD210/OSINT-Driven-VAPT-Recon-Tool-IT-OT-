"""
dns_recon.py
------------
Passive DNS lookups for a target.

For **domain** targets: enumerate A, AAAA, CNAME, MX, NS, TXT, SOA records
using standard DNS resolution (equivalent to what any public resolver would
answer -- not zone transfers or brute forcing).

For **IP address** targets: perform a passive reverse-DNS (PTR) lookup and
collect any PTR / hostname associations from the public resolver.
"""
import ipaddress

import dns.resolver
import dns.reversename


RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]


def get_dns_records(target: str, timeout: float = 5.0, is_ip: bool = False):
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    if is_ip:
        return _get_reverse_dns(target, resolver)

    records = {}
    for rtype in RECORD_TYPES:
        try:
            answers = resolver.resolve(target, rtype)
            records[rtype] = [str(r).strip() for r in answers]
        except dns.resolver.NoAnswer:
            records[rtype] = []
        except dns.resolver.NXDOMAIN:
            records[rtype] = []
        except Exception as e:
            records[rtype] = [f"error: {e}"]

    # Flag interesting TXT records (SPF/DMARC/verification tokens leak vendor info)
    interesting_txt = [t for t in records.get("TXT", []) if any(
        kw in t.lower() for kw in ["spf", "dmarc", "verification", "google-site", "ms=", "docusign"]
    )]

    return {
        "target": target,
        "records": records,
        "interesting_txt": interesting_txt,
    }


def _get_reverse_dns(ip: str, resolver, timeout: float = 5.0):
    """Passive reverse-DNS (PTR) lookup for an IP address target."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"target": ip, "records": {}, "interesting_txt": [],
                "error": f"Invalid IP address: {ip}"}

    records = {}
    hostnames = []
    try:
        rev_name = dns.reversename.from_address(str(addr))
        answers = resolver.resolve(rev_name, "PTR")
        hostnames = [str(a).strip() for a in answers]
        records["PTR"] = hostnames
    except dns.resolver.NoAnswer:
        records["PTR"] = []
    except dns.resolver.NXDOMAIN:
        records["PTR"] = []
    except Exception as e:
        records["PTR"] = [f"error: {e}"]

    return {
        "target": ip,
        "records": records,
        "interesting_txt": [],
        "hostnames": hostnames,
    }


def resolve_hosts_to_ips(hostnames, timeout: float = 5.0):
    """Resolve a list of hostnames to IPv4 addresses, skipping failures."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    resolved = {}
    for host in hostnames:
        try:
            answers = resolver.resolve(host, "A")
            resolved[host] = [str(r) for r in answers]
        except Exception:
            resolved[host] = []
    return resolved
