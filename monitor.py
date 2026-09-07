#!/usr/bin/env python3
"""
monitor.py
-----------
Runs main.py's recon for a domain, then diffs the result against the
previous stored snapshot for that domain to highlight what changed on
the external attack surface since the last run -- new/removed subdomains,
new/removed exposed IT hosts, and (highest priority) new/removed OT/ICS
exposure. Intended to be scheduled (cron/CI) between full VAPT engagements
as a lightweight continuous external-exposure check.

USAGE:
    python monitor.py --target example.com --config config.yaml
    python monitor.py --target 192.0.2.1 --config config.yaml
    # first run establishes the baseline; subsequent runs report deltas

State is stored in <outdir>/.snapshots/<domain>.json
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(__file__))
from main import load_config, run_recon  # noqa: E402


def _asset_key_set(findings, host_key):
    """Build a comparable set of 'ip:ports' strings for a list of host dicts."""
    hosts = findings.get("shodan", {}).get(host_key, [])
    return {f"{h.get('ip')}:{','.join(map(str, sorted(h.get('open_ports', []))))}" for h in hosts}


def diff_findings(previous: dict, current: dict):
    prev_subs = set(previous.get("subdomains", {}).get("subdomains", []))
    curr_subs = set(current.get("subdomains", {}).get("subdomains", []))

    prev_it = _asset_key_set(previous, "it_hosts")
    curr_it = _asset_key_set(current, "it_hosts")

    prev_ot = _asset_key_set(previous, "ot_hosts")
    curr_ot = _asset_key_set(current, "ot_hosts")

    return {
        "new_subdomains": sorted(curr_subs - prev_subs),
        "removed_subdomains": sorted(prev_subs - curr_subs),
        "new_it_assets": sorted(curr_it - prev_it),
        "removed_it_assets": sorted(prev_it - curr_it),
        "new_ot_assets": sorted(curr_ot - prev_ot),
        "removed_ot_assets": sorted(prev_ot - curr_ot),
    }


def print_delta(domain, delta):
    print(f"\n=== Attack surface change report: {domain} ===")
    any_change = False
    for label, key, is_critical in [
        ("New subdomains", "new_subdomains", False),
        ("Removed subdomains", "removed_subdomains", False),
        ("New IT assets exposed", "new_it_assets", False),
        ("Removed IT assets", "removed_it_assets", False),
        ("New OT/ICS assets exposed", "new_ot_assets", True),
        ("Removed OT/ICS assets", "removed_ot_assets", False),
    ]:
        items = delta[key]
        if items:
            any_change = True
            prefix = "!! " if is_critical else "-  "
            print(f"{prefix}{label} ({len(items)}):")
            for item in items:
                print(f"     {item}")
    if not any_change:
        print("No changes detected since last run.")
    if delta["new_ot_assets"]:
        print("\n!! ALERT: newly internet-exposed OT/ICS asset(s) detected -- investigate immediately.")


def main():
    parser = argparse.ArgumentParser(description="Attack-surface change monitor built on the OSINT VAPT recon tool.")
    parser.add_argument("--target", "--domain", dest="target", required=True, help="Target domain or IP address.")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml.")
    parser.add_argument("--outdir", default="output", help="Base output directory (snapshots stored in <outdir>/.snapshots).")
    parser.add_argument("--skip", default="", help="Comma-separated modules to skip (same as main.py).")
    args = parser.parse_args()

    cfg = load_config(args.config)
    skip = {s.strip() for s in args.skip.split(",") if s.strip()}

    snap_dir = os.path.join(args.outdir, ".snapshots")
    os.makedirs(snap_dir, exist_ok=True)
    snap_path = os.path.join(snap_dir, f"{args.target}.json")

    current = run_recon(args.target, cfg, skip)

    if os.path.exists(snap_path):
        with open(snap_path) as f:
            previous = json.load(f)
        delta = diff_findings(previous, current)
        print_delta(args.target, delta)

        delta_path = os.path.join(args.outdir, f"{args.target}_delta_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json")
        with open(delta_path, "w") as f:
            json.dump(delta, f, indent=2)
        print(f"\n[+] Delta written to {delta_path}")
    else:
        print(f"[*] No previous snapshot for {args.target} -- this run establishes the baseline.")

    with open(snap_path, "w") as f:
        json.dump(current, f, indent=2, default=str)
    print(f"[+] Snapshot updated at {snap_path}")


if __name__ == "__main__":
    main()
