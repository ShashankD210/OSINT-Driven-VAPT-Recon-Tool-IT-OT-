#!/usr/bin/env python3
"""Passive OSINT-driven VAPT recon. Use only for explicitly authorized scope."""
import argparse
import ipaddress
import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
import yaml

sys.path.insert(0, os.path.dirname(__file__))
from modules import subdomain_enum, dns_recon, whois_recon, wayback_recon
from modules import shodan_recon, censys_recon, breach_recon, vuln_correlation, remediation
from modules import asset_analysis, secure_reports
from modules.report_builder import build_report
from modules.export import export_csv, export_pdf

AVAILABLE_MODULES = ["subdomains", "dns", "whois", "wayback", "shodan", "censys", "breach"]
VALID_FORMATS = {"json", "html", "csv", "pdf"}
_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
LOG = logging.getLogger("osint")


def load_config(path):
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as stream:
            return yaml.safe_load(stream) or {}
    return {}


def validate_target(target: str) -> str:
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


def _is_ip(target):
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def run_recon(target, cfg, skip):
    target = validate_target(target)
    unknown = set(skip) - set(AVAILABLE_MODULES)
    if unknown:
        raise ValueError(f"Unknown module(s) in --skip: {', '.join(sorted(unknown))}")
    keys = cfg.get("api_keys", {})
    is_ip = _is_ip(target)
    findings = {"target": target, "is_ip": is_ip, "generated_at": datetime.now(timezone.utc).isoformat()}
    LOG.info("Recon started target=%s ip_target=%s", target, is_ip)

    def run_source(name, function, *args, **kwargs):
        try:
            result = function(*args, **kwargs)
            findings[name] = result
            error = result.get("error") if isinstance(result, dict) else None
            if error:
                LOG.warning("Source returned error source=%s target=%s error=%s", name, target, error)
        except Exception as exc:
            LOG.exception("Source failed source=%s target=%s", name, target)
            findings[name] = {"error": f"{name}: {type(exc).__name__}: {exc}"}

    if "subdomains" not in skip and not is_ip:
        run_source("subdomains", subdomain_enum.enumerate_subdomains, target)
    if "dns" not in skip:
        run_source("dns", dns_recon.get_dns_records, target, is_ip=is_ip)
    if "whois" not in skip and not is_ip:
        run_source("whois", whois_recon.get_whois, target)
    if "wayback" not in skip and not is_ip:
        run_source("wayback", wayback_recon.get_historical_urls, target)
    if "shodan" not in skip:
        key = keys.get("shodan") or os.environ.get("SHODAN_API_KEY", "")
        run_source("shodan", shodan_recon.run_shodan_recon, target, key, is_ip=is_ip)
    if "censys" not in skip:
        cid, secret = keys.get("censys_id") or os.environ.get("CENSYS_API_ID", ""), keys.get("censys_secret") or os.environ.get("CENSYS_API_SECRET", "")
        run_source("censys", censys_recon.run_censys_recon, target, cid, secret, is_ip=is_ip)
    if "breach" not in skip and not is_ip:
        key = keys.get("hibp") or os.environ.get("HIBP_API_KEY", "")
        run_source("breach", breach_recon.check_hibp_domain, target, key)
        blobs = list(findings.get("whois", {}).get("emails", []) or [])
        blobs.extend(x.get("original", "") for x in findings.get("wayback", {}).get("flagged_sensitive_paths", []))
        findings["harvested_emails"] = breach_recon.harvest_emails_from_text_blobs(blobs)

    vuln_correlation.annotate_findings(findings)
    findings["asset_inventory"] = asset_analysis.score_assets(findings)
    findings["recommendations"] = remediation.generate_recommendations(findings)
    LOG.info("Recon completed target=%s assets=%d", target, len(findings["asset_inventory"]))
    return findings


def main():
    parser = argparse.ArgumentParser(description="Passive OSINT-driven VAPT recon for authorized IT/OT environments.")
    parser.add_argument("--target", "--domain", dest="target")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--shodan-key")
    parser.add_argument("--censys-id")
    parser.add_argument("--censys-secret")
    parser.add_argument("--hibp-key")
    parser.add_argument("--skip", default="")
    parser.add_argument("--outdir")
    parser.add_argument("--formats")
    args = parser.parse_args()

    cfg = load_config(args.config)
    cfg.setdefault("api_keys", {})
    for arg, key in (("shodan_key", "shodan"), ("censys_id", "censys_id"),
                     ("censys_secret", "censys_secret"), ("hibp_key", "hibp")):
        if getattr(args, arg):
            cfg["api_keys"][key] = getattr(args, arg)
    logging.basicConfig(level=getattr(logging, str(cfg.get("logging", {}).get("level", "INFO")).upper(), logging.INFO),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    configured = cfg.get("target", {}).get("domains", [])
    targets = [args.target] if args.target else ([configured] if isinstance(configured, str) else configured)
    if not targets:
        parser.error("No target specified. Use --target or set target.domains in config.yaml.")
    try:
        targets = [validate_target(t) for t in targets]
    except ValueError as exc:
        parser.error(str(exc))
    skip = {s.strip() for s in args.skip.split(",") if s.strip()}
    unknown = skip - set(AVAILABLE_MODULES)
    if unknown:
        parser.error(f"Unknown module(s) in --skip: {', '.join(sorted(unknown))}")
    output_cfg = cfg.get("output", {})
    outdir = args.outdir or output_cfg.get("directory") or "output"
    raw_formats = args.formats if args.formats is not None else output_cfg.get("formats", ["json", "html"])
    formats = ({x.strip().lower() for x in raw_formats.split(",") if x.strip()} if isinstance(raw_formats, str)
               else {str(x).strip().lower() for x in raw_formats if str(x).strip()})
    if not formats or formats - VALID_FORMATS:
        parser.error("Formats must be one or more of: json, html, csv, pdf.")
    encryption = bool(output_cfg.get("encryption", False))
    if encryption:
        try:
            secure_reports.validate_encryption_key()
        except ValueError as exc:
            parser.error(str(exc))
    retention = output_cfg.get("retention_days", 30)
    os.makedirs(outdir, exist_ok=True)
    for removed in secure_reports.prune_reports(outdir, retention):
        LOG.info("Removed expired report path=%s", removed)

    for target in targets:
        findings = run_recon(target, cfg, skip)
        outputs = []
        for fmt in sorted(formats):
            path = os.path.join(outdir, f"{target}_recon.json" if fmt == "json" else
                f"{target}_recon.html" if fmt == "html" else
                f"{target}_assets.csv" if fmt == "csv" else f"{target}_recon.pdf")
            if fmt == "json":
                with open(path, "w", encoding="utf-8") as stream:
                    json.dump(findings, stream, indent=2, default=str)
            elif fmt == "html":
                build_report(findings, path)
            elif fmt == "csv":
                export_csv(findings, path)
            else:
                export_pdf(findings, path)
            outputs.append(secure_reports.protect_report(path, enabled=encryption))
        for path in outputs:
            LOG.info("Report written path=%s encrypted=%s", path, encryption)


if __name__ == "__main__":
    main()
