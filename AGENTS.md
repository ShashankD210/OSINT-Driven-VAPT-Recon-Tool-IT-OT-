# OSINT-Driven VAPT Recon Tool — AGENTS.md

**OSINT-driven vulnerability assessment & penetration testing reconnaissance
for combined IT and OT/ICS environments.**

This tool performs **passive** reconnaissance only. It queries third-party
public data sources (crt.sh, DNS resolvers, WHOIS, the Wayback Machine,
Shodan, Censys, HIBP). It **never** sends probing, scanning, or exploit
traffic to the target's own infrastructure or devices.

## Prerequisites

- Python 3.9+
- API keys (all optional — sources without a key are gracefully skipped):
  - Shodan (for Shodan recon)
  - Censys ID + Secret (for Censys cross-check)
  - HIBP key with verified domain (for breach exposure)

## Setup

```bash
pip install -r requirements.txt
cp config.example.yaml config.yaml
# Edit config.yaml, fill in whichever API keys you have.
```

## Commands

Run a single recon pass:
```bash
python main.py --target example.com            # uses config.yaml
python main.py --target 192.0.2.1 --formats json,html,csv,pdf
python main.py --target example.com --skip censys,breach   # skip modules
```

The `--target` flag accepts either a domain name or an IP address.
Domain-only modules (Certificate Transparency, Wayback Machine, HIBP) are
automatically skipped for IP targets; DNS performs a reverse-PTR lookup
instead.

Continuous attack-surface monitoring (re-run via cron/CI):
```bash
python monitor.py --target example.com --config config.yaml
python monitor.py --target 192.0.2.1 --config config.yaml
```

Install dependencies:
```bash
pip install -r requirements.txt
```

Compile-check / lint:
```bash
python3 -m py_compile main.py monitor.py modules/*.py
```

Functional smoke test:
```bash
python3 -c "from main import run_recon; print('import OK')"
python3 -c "from modules import vuln_correlation, remediation; print('modules OK')"
```

## Adding a new OSINT module

1. Create `modules/<name>_recon.py` returning a plain dict (no exceptions
   escape the module — return an `"error"` key instead).
2. Import it in `main.py` and add its key to `AVAILABLE_MODULES`.
3. Call it inside `run_recon()`.

## Adding new ICS protocols / CVEs / remediation advice

- **Ports & protocols**: `modules/ics_signatures.py` — `ICS_OT_PORTS`
- **CVE correlation**: `modules/vuln_correlation.py` — `CVE_DATABASE`
- **Hardening advice**: `modules/remediation.py` — `REMEDIATION_ADVICE`

## Legal & ethical use

- Only run against domains/organizations you are **explicitly authorized**
  to assess (signed scope / rules of engagement).
- Treat any exposed OT/ICS finding as sensitive: do not publish
  IPs/banners outside the authorized engagement.
- Shodan/Censys results reflect prior internet-wide scans — this tool
  never initiates new scans of the target.
- HIBP's domain-search endpoint enforces domain-ownership verification.
