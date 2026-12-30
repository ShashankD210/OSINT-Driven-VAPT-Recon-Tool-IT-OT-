#!/usr/bin/env python3
"""
monitor.py
-----------
Runs passive recon and diffs the result against a private previous snapshot.
Snapshots can contain breach metadata and harvested email addresses; files are
therefore written atomically with owner-only permissions where supported.
"""
import argparse
import ipaddress
import json
import os
import re
import stat
import sys
import tempfile
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(__file__))
from main import load_config, run_recon, validate_target  # noqa: E402


def _asset_key_set(findings, host_key):
    """Build comparable IP/port identifiers for a list of host dictionaries."""
    hosts = findings.get("shodan", {}).get(host_key, [])
    return {
        f"{host.get('ip')}:{','.join(map(str, sorted(host.get('open_ports', []))))}"
        for host in hosts
    }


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


def _snapshot_stem(target):
    """Return a filesystem-safe stable name for a previously validated target."""
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        return target
    return address.compressed.replace(":", "_")


def _write_private_json(path, payload):
    """Atomically write JSON and restrict it to the current user (mode 0600)."""
    directory = os.path.dirname(path) or "."
    fd, temporary = tempfile.mkstemp(prefix=".osint-tmp-", dir=directory)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, indent=2, default=str)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise



def prune_monitor_deltas(snapshot_dir, stem, retention_days, now=None):
    """Remove only this target's expired, regular delta JSON files."""
    if retention_days is None:
        return []
    if isinstance(retention_days, bool) or not isinstance(retention_days, int) or retention_days < 1:
        raise ValueError("monitor.delta_retention_days must be a positive integer or null.")
    now = now or datetime.now(timezone.utc)
    cutoff = now.timestamp() - retention_days * 86400
    pattern = re.compile(r"^" + re.escape(stem) + r"_delta_\\d{8}T\\d{6}Z\\.json$")
    removed = []
    for name in os.listdir(snapshot_dir):
        if not pattern.fullmatch(name):
            continue
        path = os.path.join(snapshot_dir, name)
        try:
            metadata = os.lstat(path)
            if stat.S_ISREG(metadata.st_mode) and metadata.st_mtime < cutoff:
                os.unlink(path)
                removed.append(path)
        except FileNotFoundError:
            continue
        except OSError:
            continue
    return removed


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
    parser = argparse.ArgumentParser(
        description="Attack-surface change monitor built on the OSINT VAPT recon tool."
    )
    parser.add_argument("--target", "--domain", dest="target", required=True,
                        help="Target domain or IP address.")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml.")
    parser.add_argument("--outdir", default="output",
                        help="Base output directory (snapshots stored in <outdir>/.snapshots).")
    parser.add_argument("--skip", default="", help="Comma-separated modules to skip (same as main.py).")
    args = parser.parse_args()

    try:
        target = validate_target(args.target)
    except ValueError as exc:
        parser.error(str(exc))

    skip = {item.strip() for item in args.skip.split(",") if item.strip()}
    snap_dir = os.path.join(args.outdir, ".snapshots")
    if os.path.islink(snap_dir):
        parser.error("Snapshot directory must not be a symbolic link.")
    os.makedirs(snap_dir, mode=0o700, exist_ok=True)
    try:
        os.chmod(snap_dir, 0o700)
    except OSError:
        pass

    snap_path = os.path.join(snap_dir, f"{_snapshot_stem(target)}.json")
    if os.path.islink(snap_path):
        parser.error("Snapshot file must not be a symbolic link.")

    cfg = load_config(args.config)
    monitor_cfg = cfg.get("monitor") or {}
    if not isinstance(monitor_cfg, dict):
        parser.error("The monitor configuration must be a mapping.")
    retention_days = monitor_cfg.get("delta_retention_days", 90)
    try:
        prune_monitor_deltas(snap_dir, _snapshot_stem(target), retention_days)
    except ValueError as exc:
        parser.error(str(exc))
    current = run_recon(target, cfg, skip)

    if os.path.exists(snap_path):
        with open(snap_path, encoding="utf-8") as stream:
            previous = json.load(stream)
        delta = diff_findings(previous, current)
        print_delta(target, delta)
        delta_name = f"{_snapshot_stem(target)}_delta_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
        delta_path = os.path.join(snap_dir, delta_name)
        _write_private_json(delta_path, delta)
        print(f"\n[+] Delta written to {delta_path}")
    else:
        print(f"[*] No previous snapshot for {target} -- this run establishes the baseline.")

    _write_private_json(snap_path, current)
    print(f"[+] Snapshot updated at {snap_path}")


if __name__ == "__main__":
    main()
