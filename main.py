#!/usr/bin/env python3
"""
OSINT-driven VAPT recon tool for combined IT + OT environments.

USAGE:
    python main.py --target example.com --config config.yaml
    python main.py --target 192.0.2.1 --formats json,html
    python main.py --target example.com --shodan-key XXXX --skip breach,censys

The --target flag accepts either a domain name or an IP address. Domain-only
modules (cert transparency, wayback, HIBP) are automatically skipped for IP
targets.

Only run this against domains/organizations you are explicitly authorized
to assess. This tool performs PASSIVE OSINT only (third-party public data
sources); it never sends probing/exploit traffic to the target directly.
"""
import argparse
import ipaddress
import json
import os
import sys
from datetime import datetime, timezone

import yaml

sys.path.insert(0, os.path.dirname(__file__))
from modules import subdomain_enum, dns_recon, whois_recon, wayback_recon
from modules import shodan_recon, censys_recon, breach_recon
from modules import vuln_correlation, remediation
from modules.report_builder import build_report
from modules.export import export_csv, export_pdf

AVAILABLE_MODULES = ["subdomains", "dns", "whois", "wayback", "shodan", "censys", "breach"]


def load_config(path):
    if path and os.path.exists(path):
        with open(path) as f:
            return yaml.safe_load(f) or {}
    return {}


def _is_ip(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def run_recon(target: str, cfg: dict, skip: set):
    keys = cfg.get("api_keys", {})
    is_ip = _is_ip(target)
    findings = {"target": target, "is_ip": is_ip,
                "generated_at": datetime.now(timezone.utc).isoformat()}

    print(f"[*] Target: {target} ({'IP address' if is_ip else 'domain'})")

    if "subdomains" not in skip and not is_ip:
        print("[*] Enumerating subdomains via Certificate Transparency (crt.sh)...")
        findings["subdomains"] = subdomain_enum.enumerate_subdomains(target)
        print(f"    -> {findings['subdomains']['count']} subdomains found")

    if "dns" not in skip:
        print("[*] Collecting DNS records...")
        findings["dns"] = dns_recon.get_dns_records(target, is_ip=is_ip)

    if "whois" not in skip:
        print("[*] Running WHOIS lookup...")
        findings["whois"] = whois_recon.get_whois(target)

    if "wayback" not in skip and not is_ip:
        print("[*] Querying Wayback Machine for historical/legacy paths...")
        findings["wayback"] = wayback_recon.get_historical_urls(target)
        flagged = len(findings["wayback"].get("flagged_sensitive_paths", []))
        print(f"    -> {flagged} potentially sensitive legacy paths flagged")

    if "shodan" not in skip:
        shodan_key = keys.get("shodan") or os.environ.get("SHODAN_API_KEY", "")
        print("[*] Querying Shodan for exposed IT + OT/ICS assets..." if shodan_key
              else "[!] Skipping Shodan (no API key configured)")
        findings["shodan"] = shodan_recon.run_shodan_recon(target, shodan_key, is_ip=is_ip)
        if shodan_key:
            print(f"    -> {len(findings['shodan'].get('it_hosts', []))} IT hosts, "
                  f"{len(findings['shodan'].get('ot_hosts', []))} OT/ICS hosts")

    if "censys" not in skip:
        censys_id = keys.get("censys_id") or os.environ.get("CENSYS_API_ID", "")
        censys_secret = keys.get("censys_secret") or os.environ.get("CENSYS_API_SECRET", "")
        print("[*] Querying Censys for exposed hosts..." if (censys_id and censys_secret)
              else "[*] Skipping Censys (no API credentials configured)")
        findings["censys"] = censys_recon.run_censys_recon(target, censys_id, censys_secret, is_ip=is_ip)

    if "breach" not in skip and not is_ip:
        hibp_key = keys.get("hibp") or os.environ.get("HIBP_API_KEY", "")
        print("[*] Checking HIBP domain breach exposure..." if hibp_key
              else "[!] Skipping HIBP (no API key configured)")
        findings["breach"] = breach_recon.check_hibp_domain(target, hibp_key)

        text_blobs = []
        text_blobs.extend(findings.get("whois", {}).get("emails", []) or [])
        for u in findings.get("wayback", {}).get("flagged_sensitive_paths", []):
            text_blobs.append(u.get("original", ""))
        findings["harvested_emails"] = breach_recon.harvest_emails_from_text_blobs(text_blobs)

    # Passive vulnerability correlation and remediation advice based on
    # the OT/ICS protocols discovered in OSINT results.
    findings = vuln_correlation.annotate_findings(findings)
    findings["recommendations"] = remediation.generate_recommendations(findings)

    return findings


def main():
    parser = argparse.ArgumentParser(description="OSINT-driven VAPT recon for IT/OT environments.")
    parser.add_argument("--target", "--domain", dest="target",
                        help="Target domain or IP address (overrides config.yaml, single target).")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml (see config.example.yaml).")
    parser.add_argument("--shodan-key", help="Shodan API key (overrides config).")
    parser.add_argument("--censys-id", help="Censys API ID (overrides config).")
    parser.add_argument("--censys-secret", help="Censys API secret (overrides config).")
    parser.add_argument("--hibp-key", help="HIBP API key (overrides config).")
    parser.add_argument("--skip", default="", help=f"Comma-separated modules to skip: {','.join(AVAILABLE_MODULES)}")
    parser.add_argument("--outdir", default="output", help="Output directory for JSON + HTML report.")
    parser.add_argument("--formats", default="json,html", help="Comma-separated: json,html,csv,pdf")
    args = parser.parse_args()

    cfg = load_config(args.config)
    cfg.setdefault("api_keys", {})
    if args.shodan_key:
        cfg["api_keys"]["shodan"] = args.shodan_key
    if args.censys_id:
        cfg["api_keys"]["censys_id"] = args.censys_id
    if args.censys_secret:
        cfg["api_keys"]["censys_secret"] = args.censys_secret
    if args.hibp_key:
        cfg["api_keys"]["hibp"] = args.hibp_key

    targets = [args.target] if args.target else cfg.get("target", {}).get("domains", [])
    if not targets:
        print("[!] No target specified. Use --target (domain or IP) or set target.domains in config.yaml.")
        sys.exit(1)

    skip = {s.strip() for s in args.skip.split(",") if s.strip()}
    outdir = args.outdir or cfg.get("output", {}).get("directory", "output")
    os.makedirs(outdir, exist_ok=True)
    formats = {f.strip().lower() for f in args.formats.split(",") if f.strip()}

    for target in targets:
        findings = run_recon(target, cfg, skip)

        if "json" in formats:
            json_path = os.path.join(outdir, f"{target}_recon.json")
            with open(json_path, "w") as f:
                json.dump(findings, f, indent=2, default=str)
            print(f"[+] JSON findings written to {json_path}")

        if "html" in formats:
            html_path = os.path.join(outdir, f"{target}_recon.html")
            build_report(findings, html_path)
            print(f"[+] HTML dashboard written to {html_path}")

        if "csv" in formats:
            csv_path = os.path.join(outdir, f"{target}_assets.csv")
            export_csv(findings, csv_path)
            print(f"[+] CSV asset list written to {csv_path}")

        if "pdf" in formats:
            pdf_path = os.path.join(outdir, f"{target}_recon.pdf")
            export_pdf(findings, pdf_path)
            print(f"[+] PDF summary written to {pdf_path}")


if __name__ == "__main__":
    main()
