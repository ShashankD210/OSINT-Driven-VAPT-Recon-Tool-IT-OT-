# OSINT-Driven VAPT Recon Tool (IT/OT)

Passive reconnaissance using third-party public data sources. Only assess targets covered by written authorization and an agreed scope. The tool does not probe or exploit target infrastructure. Python 3.11 or newer is required; the supported CI matrix covers Python 3.11, 3.12 and 3.13.

## Setup
```bash
python -m pip install --require-hashes -r requirements.txt
cp config.example.yaml config.yaml
python main.py --target example.com
```
API credentials may be provided in local `config.yaml` or environment variables. Do not commit credentials.

## Reliability and reporting
- HTTP sources use bounded retries, exponential backoff, per-source pacing and an in-memory TTL cache.
- Structured logs identify the source and target; source failures are retained in findings.
- Shodan and Censys observations are merged by IP into `asset_inventory`, retaining source provenance.
- Risk scores are explainable triage indicators mapped to IEC 62443 zone/conduit exposure concepts and NIST CSF 2.0 Identify/Protect. They are not a formal compliance rating or exploitability assessment.
- CVE candidates require a matching vendor/product and observed version in the curated rule range. Protocol-only matches are reported as unverified leads, not vulnerabilities. Validate every candidate against current vendor advisories before remediation.

## Report encryption and retention
Set `output.encryption: true` to encrypt each generated report with AES-256-GCM. Set `OSINT_REPORT_KEY` to a base64-encoded 32-byte random key (for example, generate one with `python -c "import secrets,base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"`). Store this key outside the repository and keep a secure backup. Encrypted files use the `.enc` suffix; plaintext files are removed after successful encryption. There is no built-in decryption command.
`output.retention_days` controls deletion of old regular files directly under the output directory; set it to `null` to disable cleanup. The default is 30 days.

## Monitoring state and CSV safety
The change monitor validates and canonicalizes the target before constructing snapshot paths. Snapshot and delta JSON files are written atomically with owner-only permissions on POSIX systems; the `.snapshots` directory is restricted to the owner. Do not place the output directory on shared storage unless its access controls are appropriate.
CSV exports neutralize formula-leading text values from external OSINT sources to reduce spreadsheet formula injection risk.

## Supply-chain security
- GitHub Actions runs a Python dependency vulnerability audit with `pip-audit` on pushes, pull requests and a weekly schedule.
- Gitleaks scans repository history for accidentally committed credentials and tokens.
- Dependabot checks Python dependencies and GitHub Actions weekly and opens update pull requests.
- `requirements.in` is the source of truth for direct runtime dependency pins. `requirements.txt` is generated from it and locks the complete transitive dependency graph with SHA-256 hashes; installs use pip's mandatory hash-checking mode.
- The Supply-chain security workflow regenerates the lock, verifies it across Python 3.11–3.13, audits the locked graph, and on the working feature branch commits refreshed lock output. For a dependency update on another branch, run this workflow manually from that branch before merging; pull requests fail if the committed lock is stale.
- On pushes to `main`, the workflow generates a reproducible CycloneDX SBOM, packages the exact source revision, and creates GitHub Sigstore attestations for build provenance and the SBOM. Artifacts are retained in the workflow run.
- Verify a downloaded source archive with `gh attestation verify source.tar.gz --repo ShashankD210/OSINT-Driven-VAPT-Recon-Tool-IT-OT-`; verify its CycloneDX SBOM attestation with `gh attestation verify source.tar.gz --repo ShashankD210/OSINT-Driven-VAPT-Recon-Tool-IT-OT- --predicate-type https://cyclonedx.org/bom`.
- The audit temporarily excludes only CVE-2026-137940 in transitive Pillow: as of 30 Dec 2026, no fixed upstream PyPI release is listed, and the application does not use Pillow ImageMath or ingest images. Remove this exception when a fixed release is published. Cryptography is constrained to patched 50.x releases.

## Monitoring history retention
`monitor.delta_retention_days` controls cleanup of old per-target monitoring delta JSON files in `output/.snapshots` (default: 90 days). Set it to `null` to keep all delta history. Cleanup only removes regular files matching the current target's generated delta naming pattern; it does not remove the current baseline snapshot, other targets' history, or report files. The setting is independent of `output.retention_days`.

## Tests
```bash
python -m py_compile main.py monitor.py modules/*.py tests/*.py
python -m unittest discover -s tests -v
# Establish/update a private monitoring baseline for an authorized target:
python monitor.py --target example.com
```
Integration tests mock external API responses and never contact real targets.
