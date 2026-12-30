#!/usr/bin/env python3
"""
OSINT-driven VAPT recon tool for combined IT + OT environments.

This tool performs passive lookups against third-party public data sources.
Only use it for targets covered by written authorization and an agreed scope.
"""
import argparse
import ipaddress
import json
import os
import re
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
VALID_FORMATS = {"json", "html", "csv", "pdf"}
_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def load_config(path):
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    return {}


def validate_target(target: str) -> str:
    """Validate and normalize a single domain or IP target before any lookup."""
    if not isinstance(target, str):
        raise ValueError("Target must be a domain name or IP address.")
    target = target.strip().rstrip(".")
    if not target or len(target) > 253 or any(c.isspace() for c in target):
        raise ValueError("Target must be a valid domain name or IP address.")
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        pass
    try:
        domain = target.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Target is not a valid IDN domain.") from exc
    labels = domain.split(".")
    if len(labels) < 2 or any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
        raise ValueError("Target must be a fully-qualified domain name or IP address (no URL, path, or CIDR).")
    return domain


def _is_ip(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def run_recon(target: str, cfg: dict, skip: set):
    target = validate_target(target)
    unknown = set(skip) - set(AVAILABLE_MODULES)
    if unknown:
        raise ValueError(f"Unknown module(s) in --skip: {', '.join(sorted(unknown))}")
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

    if "whois" not in skip and not is_ip:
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
        for url_entry in findings.get("wayback", {}).get("flagged_sensitive_paths", []):
            text_blobs.append(url_entry.get("original", ""))
        findings["harvested_emails"] = breach_recon.harvest_emails_from_text_blobs(text_blobs)

    findings = vuln_correlation.annotate_findings(findings)
    findings["recommendations"] = remediation.generate_recommendations(findings)
    return findings


def main():
    parser = argparse.ArgumentParser(description="OSINT-driven VAPT recon for IT/OT environments.")
    parser.add_argument("--target", "--domain", dest="target",
                        help="Authorized target domain or IP address (overrides config, single target).")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml (see config.example.yaml).")
    parser.add_argument("--shodan-key", help="Shodan API key (overrides config).")
    parser.add_argument("--censys-id", help="Censys API ID (overrides config).")
    parser.add_argument("--censys-secret", help="Censys API secret (overrides config).")
    parser.add_argument("--hibp-key", help="HIBP API key (overrides config).")
    parser.add_argument("--skip", default="", help=f"Comma-separated modules to skip: {','.join(AVAILABLE_MODULES)}")
    parser.add_argument("--outdir", help="Output directory (default: config output.directory or output).")
    parser.add_argument("--formats", help="Comma-separated output formats: json,html,csv,pdf.")
    args = parser.parse_args()

    cfg = load_config(args.config)
    cfg.setdefault("api_keys", {})
    for arg_name, key_name in (("shodan_key", "shodan"), ("censys_id", "censys_id"),
                               ("censys_secret", "censys_secret"), ("hibp_key", "hibp")):
        value = getattr(args, arg_name)
        if value:
            cfg["api_keys"][key_name] = value

    configured_targets = cfg.get("target", {}).get("domains", [])
    targets = [args.target] if args.target else configured_targets
    if isinstance(targets, str):
        targets = [targets]
    if not isinstance(targets, list) or not targets:
        parser.error("No target specified. Use --target or set target.domains in config.yaml.")
    try:
        targets = [validate_target(t) for t in targets]
    except ValueError as exc:
        parser.error(str(exc))

    skip = {s.strip() for s in args.skip.split(",") if s.strip()}
    unknown = skip - set(AVAILABLE_MODULES)
    if unknown:
        parser.error(f"Unknown module(s) in --skip: {', '.join(sorted(unknown))}")
    outdir = args.outdir or cfg.get("output", {}).get("directory") or "output"
    configured_formats = cfg.get("output", {}).get("formats", ["json", "html"])
    raw_formats = args.formats if args.formats is not None else configured_formats
    if isinstance(raw_formats, str):
        formats = {f.strip().lower() for f in raw_formats.split(",") if f.strip()}
    else:
        formats = {str(f).strip().lower() for f in raw_formats if str(f).strip()}
    invalid_formats = formats - VALID_FORMATS
    if not formats or invalid_formats:
        parser.error("Formats must be one or more of: json, html, csv, pdf.")

    os.makedirs(outdir, exist_ok=True)
    for target in targets:
        findings = run_recon(target, cfg, skip)
        if "json" in formats:
            path = os.path.join(outdir, f"{target}_recon.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(findings, f, indent=2, default=str)
            print(f"[+] JSON findings written to {path}")
        if "html" in formats:
            path = os.path.join(outdir, f"{target}_recon.html")
            build_report(findings, path)
            print(f"[+] HTML dashboard written to {path}")
        if "csv" in formats:
            path = os.path.join(outdir, f"{target}_assets.csv")
            export_csv(findings, path)
            print(f"[+] CSV asset list written to {path}")
        if "pdf" in formats:
            path = os.path.join(outdir, f"{target}_recon.pdf")
            export_pdf(findings, path)
            print(f"[+] PDF summary written to {path}")


if __name__ == "__main__":
    main()
