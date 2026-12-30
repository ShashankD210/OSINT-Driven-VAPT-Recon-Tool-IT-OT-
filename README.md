# OSINT-Driven VAPT Recon Tool (IT + OT)

A passive open-source-intelligence (OSINT) reconnaissance tool for the
**information-gathering phase** of a Vulnerability Assessment & Penetration
Test (VAPT) engagement, covering both IT and OT/ICS attack surface.

The `--target` flag accepts either a **domain name** or an **IP address**.
Domain-only modules (Certificate Transparency, Wayback Machine, HIBP) are
automatically skipped for IP targets; DNS performs a reverse-PTR lookup
instead.

It does **not** scan, connect to, authenticate against, or exploit the
target's own infrastructure. It only queries third-party public data
sources that have already indexed publicly available information:

| Source | What it provides | API key needed? |
|---|---|---|
| crt.sh (Certificate Transparency) | Subdomain discovery | No |
| DNS (public resolver) | A/AAAA/MX/NS/TXT/SOA/CNAME records, or reverse-PTR for IPs | No |
| WHOIS | Registrar, org, registration dates | No |
| Wayback Machine (archive.org) | Historical/legacy URLs, forgotten endpoints | No |
| Shodan | Internet-wide scan index — exposed IT services **and** OT/ICS protocols (Modbus, S7comm, DNP3, IEC 60870-104, BACnet, EtherNet/IP, etc.) | Yes |
| Censys | Cross-check of exposed hosts/services | Yes |
| Have I Been Pwned | Domain-wide breach exposure (requires domain verified in HIBP) | Yes |

Output formats (pick any combination with `--formats`):

- **JSON** — raw findings, for tooling/ingestion
- **HTML** — self-contained dashboard styled like an industrial control-panel
  readout, with OT/ICS findings called out separately from IT since they carry
  a different risk profile (most ICS protocols have no built-in auth)
- **CSV** — one row per discovered asset, spreadsheet-friendly
- **PDF** — print/share-friendly summary, e.g. to attach to a client report

Recognizes 28 OT/ICS protocols out of the box (Modbus, S7comm, DNP3,
IEC 60870-104, IEC 61850 MMS, BACnet, EtherNet/IP, PROFINET, CoDeSys,
Triconex TriStation, Beckhoff ADS, OPC UA, Niagara Fox, and more — see
`modules/ics_signatures.py`).

After recon, the tool **passively correlates** discovered OT/ICS protocols
against a curated CVE database (`modules/vuln_correlation.py`) and generates
prioritized hardening recommendations (`modules/remediation.py`). These
findings appear in every output format — a `recommendations` array and
per-banner `vulnerabilities` list in the JSON, dedicated panels in the HTML
dashboard, a `cve_references` column in the CSV, and Correlated Vulnerabilities
+ Remediation Recommendations sections in the PDF.

There's also `monitor.py`, a wrapper for **continuous external attack-surface
monitoring** between full VAPT engagements: it re-runs recon on a schedule,
diffs against the last snapshot, and flags anything new — with a dedicated
alert when a *new* OT/ICS asset appears on the internet.

## ⚠️ Legal & ethical use

- Only run this against domains/organizations you are **explicitly
  authorized** to assess (signed scope / rules of engagement).
- Shodan and Censys results reflect **prior** internet-wide scans they
  already performed — this tool doesn't initiate new scans of the target.
- HIBP's domain-search endpoint itself enforces domain-ownership
  verification; you can't pull breach data for a domain you don't control
  there regardless of what this tool sends it.
- Treat any exposed OT/ICS finding as sensitive: don't publish IPs/banners
  outside the authorized engagement, and report to the asset owner promptly.
- This tool is for the **recon/discovery** phase only. It does not contain
  exploitation, credential-attack, or intrusive-scanning functionality by
  design — pair its output with your normal authorized VAPT toolchain
  (e.g. Nmap/Nessus/Metasploit run under proper scope) for later phases.

## Setup

```bash
pip install -r requirements.txt
cp config.example.yaml config.yaml
# config.yaml is local-only and intentionally not tracked by Git
# edit config.yaml and add whichever API keys you have -- all are optional,
# sources without a key are simply skipped
```

## Usage

```bash
# Single domain, using config.yaml for keys
python main.py --target example.com

# IP address target (domain-only modules auto-skipped, reverse DNS used instead)
python main.py --target 192.0.2.1 --formats json,html

# Override keys via flags instead of config.yaml
python main.py --target example.com --shodan-key XXXX --hibp-key YYYY

# Skip specific modules (e.g. no Censys account)
python main.py --target example.com --skip censys,breach

# Process every domain listed in config.yaml's target.domains
python main.py --config config.yaml

# Choose output formats explicitly (default is json,html)
python main.py --target example.com --formats json,html,csv,pdf
```

Output lands in `output/<target>_recon.{json,html,csv,pdf}` depending on
`--formats`. Open the `.html` file in a browser for the dashboard.

The JSON findings include:
- `target` / `is_ip` — the scanned target and whether it was an IP address
- `recommendations` — prioritized hardening advice based on the findings
- `shodan` → `ot_hosts` → `banners[*].vulnerabilities` — passively-correlated CVEs

### Continuous monitoring between engagements

```bash
# First run establishes the baseline snapshot
python monitor.py --target example.com --config config.yaml

# Re-run later (e.g. via cron/CI) -- reports what changed since last time
python monitor.py --target example.com --config config.yaml

# Also works with IP addresses
python monitor.py --target 192.0.2.1 --config config.yaml
```

Snapshots are stored in `output/.snapshots/<target>.json`; each run after
the first writes a `<target>_delta_<timestamp>.json` describing new/removed
subdomains and IT/OT assets, and prints an explicit alert if a **new**
OT/ICS asset has appeared on the internet since the last check.

## Project layout

```
VAPTtoolforOT|ITfromOSINT/
├── main.py                     # CLI orchestrator (--target accepts domain or IP)
├── monitor.py                  # attack-surface change detection wrapper
├── config.example.yaml         # copy to config.yaml
├── config.yaml                 # your API keys (git-ignored)
├── requirements.txt
├── AGENTS.md                   # agent instructions + command reference
├── kilo.json                   # project config for Kilo Code
├── .kilo/commands/             # automated slash commands
│   ├── run-recon.md            # /run-recon
│   ├── monitor-surface.md      # /monitor-surface
│   ├── install-deps.md         # /install-deps
│   ├── lint.md                 # /lint
│   └── test.md                 # /test
├── modules/
│   ├── subdomain_enum.py       # crt.sh certificate transparency (domain only)
│   ├── dns_recon.py            # passive DNS lookups + reverse-PTR for IPs
│   ├── whois_recon.py          # WHOIS
│   ├── wayback_recon.py        # archive.org historical URLs (domain only)
│   ├── shodan_recon.py         # Shodan IT + OT/ICS queries (domain + IP)
│   ├── censys_recon.py         # Censys cross-check (domain + IP)
│   ├── breach_recon.py         # HIBP domain breach + email harvesting (domain only)
│   ├── ics_signatures.py       # OT/ICS port→protocol→asset reference DB (28 protocols)
│   ├── vuln_correlation.py     # passive CVE lookup for discovered OT/ICS protocols
│   ├── remediation.py          # protocol-specific hardening advice + recommendations
│   ├── report_builder.py       # HTML dashboard generator
│   └── export.py               # CSV + PDF export
└── output/                     # results land here (+ .snapshots/ for monitor.py)
```

## Automated commands (Kilo Code)

The project includes ready-to-use slash commands in `.kilo/commands/`.
From a Kilo Code session, run:

| Command | What it does |
|---|---|
| `/install-deps` | Install Python dependencies |
| `/lint` | Compile-check all Python files (`py_compile`) |
| `/test` | Run the functional smoke test (IP detection, CVE correlation, recommendations) |
| `/run-recon` | Run a single OSINT recon pass (HTML + JSON) for a domain or IP |
| `/monitor-surface` | Run continuous attack-surface monitoring with change detection |

These files are plain Markdown with YAML frontmatter — edit them to match
your environment (e.g. swap `--break-system-packages` for a virtualenv if
preferred).

## Quick start

```bash
pip install -r requirements.txt
cp config.example.yaml config.yaml
# config.yaml and generated output/ reports are excluded from Git
python main.py --target example.com --formats json,html,csv,pdf

# Run offline unit tests and compile checks
python -m unittest discover -s tests -v
python -m py_compile main.py monitor.py modules/*.py tests/*.py
```

## Extending it

- **More ICS protocols**: add entries to `ICS_OT_PORTS` in
  `modules/ics_signatures.py` (port → protocol name, asset type, risk note).
- **CVE correlation**: add entries to `CVE_DATABASE` in
  `modules/vuln_correlation.py`; the `correlate()` function matches
  discovered protocol names/banners against this database passively.
- **More OSINT sources**: add a new `modules/<name>_recon.py` following the
  existing pattern (return a plain dict, no exceptions escape the module),
  wire it into `main.py`'s `run_recon()` and `AVAILABLE_MODULES`.
- **More remediation advice**: add entries to `REMEDIATION_ADVICE` in
  `modules/remediation.py`, or extend `generate_recommendations()` for new
  finding types.
- **Different report formats**: `modules/report_builder.py` takes the same
  `findings` dict `main.py` writes to JSON — reuse that dict for a PDF/CSV
  exporter if needed.
- **Scheduling**: wrap `main.py` in cron/CI for periodic external-attack-
  surface monitoring between full VAPT engagements.
