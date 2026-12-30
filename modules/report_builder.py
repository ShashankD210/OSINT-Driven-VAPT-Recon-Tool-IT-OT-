"""
report_builder.py
-------------------
Renders the aggregated OSINT recon findings into a single self-contained
HTML dashboard. Visual language borrows deliberately from HMI/SCADA
control-panel screens (the subject matter itself), not a generic SaaS
dashboard: segmented panels with corner-bracket framing, amber for
OT/ICS findings, teal for general IT findings, monospace data readouts.
"""
from datetime import datetime, timezone
import html


def _esc(v):
    return html.escape(str(v)) if v is not None else ""


def _corner_panel(title, accent, body_html, badge=None):
    badge_html = f'<span class="badge" style="border-color:{accent};color:{accent}">{_esc(badge)}</span>' if badge else ""
    return f"""
    <section class="panel" style="--accent:{accent}">
      <div class="panel-frame">
        <div class="panel-head">
          <h3>{_esc(title)}</h3>
          {badge_html}
        </div>
        <div class="panel-body">
          {body_html}
        </div>
      </div>
    </section>
    """


def _table(headers, rows):
    if not rows:
        return '<p class="empty">No data returned.</p>'
    th = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    trs = ""
    for row in rows:
        tds = "".join(f"<td>{_esc(c)}</td>" for c in row)
        trs += f"<tr>{tds}</tr>"
    return f'<table><thead><tr>{th}</tr></thead><tbody>{trs}</tbody></table>'


def build_report(findings: dict, output_path: str):
    domain = findings.get("target", findings.get("domain", "unknown"))
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    subdomains = findings.get("subdomains", {})
    dns_data = findings.get("dns", {})
    whois_data = findings.get("whois", {})
    wayback = findings.get("wayback", {})
    shodan_data = findings.get("shodan", {})
    censys_data = findings.get("censys", {})
    breach_data = findings.get("breach", {})
    emails = findings.get("harvested_emails", [])

    ot_host_count = len(shodan_data.get("ot_hosts", []))
    it_host_count = len(shodan_data.get("it_hosts", [])) + len(censys_data.get("hosts", []))
    subdomain_count = subdomains.get("count", 0)
    flagged_paths = wayback.get("flagged_sensitive_paths", [])
    breached_accounts = breach_data.get("breached_accounts", [])
    recommendations = findings.get("recommendations", [])

    # Collect correlated vulnerabilities from OT/ICS banners
    vuln_list = []
    for h in shodan_data.get("ot_hosts", []):
        for b in h.get("banners", []):
            for v in b.get("vulnerabilities", []):
                vuln_list.append({
                    "ip": h.get("ip", ""),
                    "protocol": b.get("ics_protocol", ""),
                    "cve": v.get("cve", ""),
                    "risk": v.get("risk", ""),
                    "desc": v.get("desc", ""),
                })
    vuln_count = len(vuln_list)

    # ---- Summary stat strip ----
    stats = [
        ("SUBDOMAINS", subdomain_count, "#4FB6C9"),
        ("IT ASSETS EXPOSED", it_host_count, "#4FB6C9"),
        ("OT/ICS ASSETS EXPOSED", ot_host_count, "#E8A33D" if ot_host_count else "#4CAF7D"),
        ("FLAGGED LEGACY PATHS", len(flagged_paths), "#D64545" if flagged_paths else "#4CAF7D"),
        ("BREACHED ACCOUNTS", len(breached_accounts), "#D64545" if breached_accounts else "#4CAF7D"),
        ("CORRELATED VULNS", vuln_count, "#D64545" if vuln_count else "#4CAF7D"),
    ]
    stat_html = "".join(f"""
        <div class="stat" style="--accent:{color}">
          <div class="stat-value">{val}</div>
          <div class="stat-label">{label}</div>
        </div>""" for label, val, color in stats)

    # ---- OT/ICS panel (the critical one) ----
    ot_rows = []
    for h in shodan_data.get("ot_hosts", []):
        protos = ", ".join(sorted({b.get("ics_protocol", "?") for b in h.get("banners", [])}))
        assets = ", ".join(sorted({b.get("likely_asset_type", "?") for b in h.get("banners", []) if b.get("likely_asset_type")}))
        ot_rows.append([h.get("ip"), ", ".join(h.get("hostnames", [])) or "-", ", ".join(map(str, h.get("open_ports", []))), protos, assets])
    ot_body = _table(["IP", "Hostname", "Open Ports", "Protocol", "Likely Asset"], ot_rows)
    if ot_host_count:
        ot_body += '<p class="warn-note">⚠ Internet-exposed OT/ICS protocol(s) detected. These typically lack authentication/encryption by design and should be validated for legitimate remote-access need, then isolated behind a firewall/VPN/DMZ if confirmed unnecessary.</p>'

    # ---- IT assets panel ----
    it_rows = []
    for h in shodan_data.get("it_hosts", []):
        it_rows.append([h.get("ip"), ", ".join(h.get("hostnames", [])) or "-", ", ".join(map(str, h.get("open_ports", []))), h.get("org") or "-"])
    for h in censys_data.get("hosts", []):
        it_rows.append([h.get("ip"), "-", ", ".join(map(str, h.get("open_ports", []))), h.get("autonomous_system") or "-"])
    it_body = _table(["IP", "Hostname", "Open Ports", "Org/AS"], it_rows)

    # ---- Subdomains panel ----
    sub_list = subdomains.get("subdomains", [])
    sub_body = "<div class='chip-list'>" + "".join(f"<span class='chip'>{_esc(s)}</span>" for s in sub_list[:150]) + "</div>" if sub_list else "<p class='empty'>No subdomains found.</p>"
    if len(sub_list) > 150:
        sub_body += f"<p class='muted'>...and {len(sub_list) - 150} more (see JSON export).</p>"

    # ---- DNS panel ----
    dns_rows = [[rtype, ", ".join(vals) if vals else "-"] for rtype, vals in dns_data.get("records", {}).items()]
    dns_body = _table(["Record Type", "Values"], dns_rows)

    # ---- WHOIS panel ----
    w = whois_data
    whois_rows = [
        ["Registrar", w.get("registrar") or "-"],
        ["Organization", w.get("org") or "-"],
        ["Country", w.get("country") or "-"],
        ["Created", w.get("creation_date") or "-"],
        ["Expires", w.get("expiration_date") or "-"],
        ["Name Servers", ", ".join(w.get("name_servers") or []) or "-"],
    ]
    whois_body = _table(["Field", "Value"], whois_rows)

    # ---- Wayback / legacy exposure panel ----
    wb_rows = [[u.get("original"), u.get("timestamp"), u.get("statuscode")] for u in flagged_paths[:50]]
    wb_body = _table(["Archived URL", "First Seen", "Status"], wb_rows)

    # ---- Human attack surface panel ----
    breach_rows = [[b if isinstance(b, str) else b.get("Name", "-")] for b in breached_accounts]
    breach_body = _table(["Breach"], breach_rows)
    email_body = "<div class='chip-list'>" + "".join(f"<span class='chip mono'>{_esc(e)}</span>" for e in emails) + "</div>" if emails else "<p class='empty'>No emails harvested from collected sources.</p>"

    panels = "".join([
        _corner_panel("OT / ICS Exposure", "#E8A33D", ot_body, badge="CRITICAL" if ot_host_count else "CLEAR"),
        _corner_panel("IT Asset Exposure", "#4FB6C9", it_body),
        _corner_panel("Subdomains (Certificate Transparency)", "#4FB6C9", sub_body),
        _corner_panel("DNS Records", "#4FB6C9", dns_body),
        _corner_panel("WHOIS / Registration", "#4FB6C9", whois_body),
        _corner_panel("Legacy / Sensitive Archived Paths", "#D64545" if flagged_paths else "#4CAF7D", wb_body),
        _corner_panel("Breach Exposure", "#D64545" if breached_accounts else "#4CAF7D", breach_body),
        _corner_panel("Harvested Email Addresses", "#4FB6C9", email_body),
    ])

    # ---- Vulnerabilities panel ----
    if vuln_list:
        vuln_rows = [[v["ip"], v["protocol"], v["cve"], v["risk"], v["desc"]] for v in vuln_list]
        vuln_body = _table(["IP", "Protocol", "CVE", "Risk", "Description"], vuln_rows)
        if any(v["risk"].lower() == "critical" for v in vuln_list):
            vuln_body += '<p class="warn-note">! Correlated high/critical CVEs with known OT/ICS exploits. Prioritise patching and network isolation.</p>'
    else:
        vuln_body = '<p class="empty">No known CVEs correlated against discovered OT/ICS protocols.</p>'
    panels += _corner_panel("Correlated Vulnerabilities", "#D64545" if vuln_list else "#4CAF7D", vuln_body)

    # ---- Deduplicated asset risk panel ----
    inventory = findings.get("asset_inventory", [])
    risk_rows = [[a.get("ip"), ", ".join(a.get("sources", [])), ", ".join(map(str, a.get("open_ports", []))),
                  a.get("risk_score", 0), a.get("risk_level", ""), "; ".join(a.get("risk_reasons", []))]
                 for a in inventory]
    panels += _corner_panel("Deduplicated Asset Risk Triage", "#E8A33D" if any(a.get("risk_score", 0) >= 55 for a in inventory) else "#4FB6C9",
        _table(["IP", "Sources", "Ports", "Score", "Level", "Reasons"], risk_rows))

    # ---- Remediation / Recommendations panel ----
    if recommendations:
        rec_rows = [[r["priority"], r["category"], r["recommendation"]] for r in recommendations]
        rec_body = _table(["Priority", "Category", "Recommendation"], rec_rows)
    else:
        rec_body = '<p class="empty">No recommendations generated.</p>'
    panels += _corner_panel("Remediation Recommendations", "#4FB6C9", rec_body)

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>OSINT VAPT Recon — {_esc(domain)}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
  :root {{
    --bg: #14181F;
    --panel-bg: #1B2027;
    --panel-bg-2: #20262F;
    --line: #2E3642;
    --text: #E8EDF2;
    --text-dim: #8B95A1;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    background-image:
      linear-gradient(rgba(255,255,255,0.015) 1px, transparent 1px),
      linear-gradient(90deg, rgba(255,255,255,0.015) 1px, transparent 1px);
    background-size: 28px 28px;
    color: var(--text);
    font-family: 'IBM Plex Sans', sans-serif;
    line-height: 1.5;
  }}
  header {{
    padding: 28px 40px 20px;
    border-bottom: 1px solid var(--line);
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
    flex-wrap: wrap;
    gap: 12px;
  }}
  header .title-block h1 {{
    margin: 0 0 6px;
    font-size: 1.6rem;
    font-weight: 700;
    letter-spacing: 0.2px;
  }}
  header .title-block .sub {{
    color: var(--text-dim);
    font-family: 'IBM Plex Mono', monospace;
    font-size: 0.82rem;
  }}
  header .meta {{
    font-family: 'IBM Plex Mono', monospace;
    font-size: 0.78rem;
    color: var(--text-dim);
    text-align: right;
  }}
  .stat-strip {{
    display: flex;
    flex-wrap: wrap;
    gap: 1px;
    background: var(--line);
    border-bottom: 1px solid var(--line);
  }}
  .stat {{
    flex: 1 1 160px;
    background: var(--panel-bg);
    padding: 18px 20px;
    border-top: 3px solid var(--accent);
  }}
  .stat-value {{
    font-family: 'IBM Plex Mono', monospace;
    font-size: 2rem;
    font-weight: 600;
    color: var(--accent);
  }}
  .stat-label {{
    margin-top: 4px;
    font-size: 0.72rem;
    letter-spacing: 0.4px;
    color: var(--text-dim);
  }}
  main {{
    padding: 28px 40px 60px;
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
    gap: 22px;
  }}
  .panel {{ position: relative; }}
  .panel-frame {{
    background: var(--panel-bg);
    border: 1px solid var(--line);
    position: relative;
  }}
  .panel-frame::before, .panel-frame::after {{
    content: "";
    position: absolute;
    width: 10px; height: 10px;
    border: 2px solid var(--accent);
  }}
  .panel-frame::before {{ top: -1px; left: -1px; border-right: none; border-bottom: none; }}
  .panel-frame::after {{ bottom: -1px; right: -1px; border-left: none; border-top: none; }}
  .panel-head {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 14px 18px;
    border-bottom: 1px solid var(--line);
  }}
  .panel-head h3 {{
    margin: 0;
    font-size: 0.95rem;
    font-weight: 600;
  }}
  .badge {{
    font-family: 'IBM Plex Mono', monospace;
    font-size: 0.68rem;
    padding: 3px 8px;
    border: 1px solid;
    letter-spacing: 0.5px;
  }}
  .panel-body {{
    padding: 16px 18px 20px;
    max-height: 380px;
    overflow-y: auto;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; }}
  th {{
    text-align: left;
    font-weight: 500;
    color: var(--text-dim);
    font-size: 0.72rem;
    letter-spacing: 0.3px;
    padding: 6px 8px;
    border-bottom: 1px solid var(--line);
  }}
  td {{
    padding: 7px 8px;
    border-bottom: 1px solid var(--line);
    font-family: 'IBM Plex Mono', monospace;
    font-size: 0.78rem;
    vertical-align: top;
  }}
  tr:last-child td {{ border-bottom: none; }}
  .empty {{ color: var(--text-dim); font-size: 0.85rem; }}
  .muted {{ color: var(--text-dim); font-size: 0.75rem; margin-top: 8px; }}
  .warn-note {{
    margin-top: 12px;
    padding: 10px 12px;
    background: rgba(232,163,61,0.08);
    border-left: 3px solid #E8A33D;
    font-size: 0.8rem;
    color: #E8C48A;
  }}
  .chip-list {{ display: flex; flex-wrap: wrap; gap: 6px; }}
  .chip {{
    background: var(--panel-bg-2);
    border: 1px solid var(--line);
    padding: 4px 9px;
    font-size: 0.75rem;
    color: var(--text);
  }}
  .chip.mono {{ font-family: 'IBM Plex Mono', monospace; }}
  footer {{
    padding: 20px 40px 40px;
    color: var(--text-dim);
    font-size: 0.72rem;
    font-family: 'IBM Plex Mono', monospace;
    border-top: 1px solid var(--line);
  }}
</style>
</head>
<body>
  <header>
    <div class="title-block">
      <h1>OSINT-Driven VAPT Recon Dashboard</h1>
      <div class="sub">TARGET: {_esc(domain)}</div>
    </div>
    <div class="meta">
      GENERATED {_esc(generated_at)}<br>
      SOURCES: crt.sh · DNS · WHOIS · Wayback · Shodan · Censys · HIBP
    </div>
  </header>

  <div class="stat-strip">{stat_html}</div>

  <main>{panels}</main>

  <footer>
    Passive OSINT only — no traffic was sent to the target's own infrastructure or OT/ICS devices.
    For authorized security assessment use only. Validate all findings manually before acting on them.
  </footer>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_doc)

    return output_path
