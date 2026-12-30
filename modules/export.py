"""
export.py
----------
Additional export formats for the findings dict produced by main.py:
- CSV: one row per discovered asset (flattened, spreadsheet-friendly)
- PDF: a print/share-friendly summary report (using reportlab), separate
  from the interactive HTML dashboard -- useful for attaching to a VAPT
  engagement report or emailing to a client who doesn't want an HTML file.
"""
import csv
import html
from datetime import datetime, timezone

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)


def _safe_csv_cell(value):
    """Neutralize spreadsheet formulas in untrusted OSINT-derived text cells."""
    if not isinstance(value, str):
        return value
    candidate = value.lstrip(" \\t\\r\\n")
    if candidate.startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def export_csv(findings: dict, path: str):
    """Flatten all discovered assets (IT + OT/ICS) into one CSV, one row per asset."""
    domain = findings.get("target", findings.get("domain", ""))
    rows = []

    shodan_data = findings.get("shodan", {})
    for h in shodan_data.get("it_hosts", []):
        rows.append({
            "domain": domain, "category": "IT", "ip": h.get("ip"),
            "hostnames": "; ".join(h.get("hostnames", [])),
            "open_ports": "; ".join(map(str, h.get("open_ports", []))),
            "protocol": "", "asset_type": "", "org": h.get("org", ""),
            "source": "Shodan",
        })
    for h in shodan_data.get("ot_hosts", []):
        protos = sorted({b.get("ics_protocol", "") for b in h.get("banners", [])})
        assets = sorted({b.get("likely_asset_type", "") for b in h.get("banners", []) if b.get("likely_asset_type")})
        cves = sorted({v.get("cve", "") for b in h.get("banners", []) for v in b.get("vulnerabilities", []) if v.get("cve")})
        rows.append({
            "domain": domain, "category": "OT/ICS", "ip": h.get("ip"),
            "hostnames": "; ".join(h.get("hostnames", [])),
            "open_ports": "; ".join(map(str, h.get("open_ports", []))),
            "protocol": "; ".join(protos), "asset_type": "; ".join(assets),
            "org": h.get("org", ""), "source": "Shodan",
            "cve_references": "; ".join(cves),
        })

    censys_data = findings.get("censys", {})
    for h in censys_data.get("hosts", []):
        protos = sorted({s.get("ics_protocol", "") for s in h.get("services", []) if s.get("ics_protocol")})
        category = "OT/ICS" if protos else "IT"
        rows.append({
            "domain": domain, "category": category, "ip": h.get("ip"),
            "hostnames": "", "open_ports": "; ".join(map(str, h.get("open_ports", []))),
            "protocol": "; ".join(protos), "asset_type": "",
            "org": h.get("autonomous_system", ""), "source": "Censys",
        })

    for asset in findings.get("asset_inventory", []):
        rows.append({
            "domain": domain, "category": "; ".join(asset.get("categories", [])),
            "ip": asset.get("ip"), "hostnames": "; ".join(asset.get("hostnames", [])),
            "open_ports": "; ".join(map(str, asset.get("open_ports", []))),
            "protocol": "", "asset_type": "", "org": asset.get("org", ""),
            "source": "; ".join(asset.get("sources", [])), "cve_references": "",
            "risk_score": asset.get("risk_score", 0), "risk_level": asset.get("risk_level", ""),
            "risk_reasons": "; ".join(asset.get("risk_reasons", [])),
        })

    fieldnames = ["domain", "category", "ip", "hostnames", "open_ports", "protocol", "asset_type",
                  "org", "source", "cve_references", "risk_score", "risk_level", "risk_reasons"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        if rows:
            writer.writerows(
                {key: _safe_csv_cell(value) for key, value in row.items()}
                for row in rows
            )
        else:
            writer.writerow({k: "" for k in fieldnames})
    return path


def export_pdf(findings: dict, path: str):
    """Generate a print-friendly PDF summary of the recon findings."""
    domain = findings.get("target", findings.get("domain", "unknown"))
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    doc = SimpleDocTemplate(path, pagesize=letter,
                             topMargin=0.75 * inch, bottomMargin=0.75 * inch,
                             leftMargin=0.75 * inch, rightMargin=0.75 * inch)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("TitleX", parent=styles["Title"], fontSize=18, spaceAfter=4)
    sub_style = ParagraphStyle("SubX", parent=styles["Normal"], textColor=colors.grey, fontSize=9, spaceAfter=18)
    h2 = ParagraphStyle("H2X", parent=styles["Heading2"], spaceBefore=16, spaceAfter=6)
    warn = ParagraphStyle("WarnX", parent=styles["Normal"], textColor=colors.HexColor("#8a5a00"),
                           backColor=colors.HexColor("#FFF3D6"), borderPadding=6, spaceAfter=10)
    normal = styles["Normal"]

    story = [
        Paragraph("OSINT-Driven VAPT Recon Summary", title_style),
        Paragraph(f"Target: {html.escape(str(domain))} &nbsp;|&nbsp; Generated: {html.escape(generated_at)}", sub_style),
    ]

    # Summary stats
    subdomains = findings.get("subdomains", {})
    shodan_data = findings.get("shodan", {})
    censys_data = findings.get("censys", {})
    breach_data = findings.get("breach", {})
    wayback = findings.get("wayback", {})

    it_count = len(shodan_data.get("it_hosts", [])) + len(censys_data.get("hosts", []))
    ot_count = len(shodan_data.get("ot_hosts", []))
    stat_table = Table([
        ["Subdomains", "IT Assets", "OT/ICS Assets", "Flagged Paths", "Breached Accts"],
        [
            subdomains.get("count", 0), it_count, ot_count,
            len(wayback.get("flagged_sensitive_paths", [])),
            len(breach_data.get("breached_accounts", [])),
        ],
    ], hAlign="LEFT", colWidths=[1.0 * inch] * 5)
    stat_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1B2027")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 1), (-1, 1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(stat_table)

    # OT/ICS section (priority)
    story.append(Paragraph("OT / ICS Exposure", h2))
    ot_hosts = shodan_data.get("ot_hosts", [])
    if ot_hosts:
        story.append(Paragraph(
            "Internet-exposed OT/ICS protocol(s) detected. These typically lack "
            "authentication/encryption by design. Validate legitimate remote-access "
            "need and isolate behind firewall/VPN/DMZ if unnecessary.", warn))
        data = [["IP", "Hostname", "Ports", "Protocol", "Likely Asset"]]
        for h in ot_hosts:
            protos = ", ".join(sorted({b.get("ics_protocol", "?") for b in h.get("banners", [])}))
            assets = ", ".join(sorted({b.get("likely_asset_type", "?") for b in h.get("banners", []) if b.get("likely_asset_type")}))
            data.append([
                h.get("ip", ""), ", ".join(h.get("hostnames", [])) or "-",
                ", ".join(map(str, h.get("open_ports", []))), protos, assets,
            ])
        story.append(_styled_table(data, col_widths=[0.85 * inch, 1.4 * inch, 0.6 * inch, 1.5 * inch, 1.65 * inch]))
    else:
        story.append(Paragraph("No internet-exposed OT/ICS protocols identified via Shodan.", normal))

    # Correlated vulnerabilities section
    story.append(Paragraph("Correlated Vulnerabilities", h2))
    vuln_rows = []
    for h in ot_hosts:
        for b in h.get("banners", []):
            for v in b.get("vulnerabilities", []):
                vuln_rows.append([h.get("ip", ""), b.get("ics_protocol", ""), v.get("cve", ""), v.get("risk", ""), v.get("desc", "")])
    if vuln_rows:
        data = [["IP", "Protocol", "CVE", "Risk", "Description"]]
        for row in vuln_rows[:30]:
            data.append(row)
        story.append(_styled_table(data, col_widths=[0.75 * inch, 1.25 * inch, 0.9 * inch, 0.6 * inch, 2.55 * inch]))
    else:
        story.append(Paragraph("No known CVEs correlated against discovered OT/ICS protocols.", normal))

    # Remediation recommendations section
    recommendations = findings.get("recommendations", [])
    story.append(Paragraph("Remediation Recommendations", h2))
    if recommendations:
        data = [["Priority", "Category", "Recommendation"]]
        for r in recommendations:
            data.append([r.get("priority", ""), r.get("category", ""), r.get("recommendation", "")])
        story.append(_styled_table(data, col_widths=[0.6 * inch, 1.6 * inch, 4.3 * inch]))
    else:
        story.append(Paragraph("No recommendations generated.", normal))

    # IT section
    story.append(Paragraph("IT Asset Exposure", h2))
    it_hosts = shodan_data.get("it_hosts", [])
    if it_hosts:
        data = [["IP", "Hostname", "Ports", "Org"]]
        for h in it_hosts:
            data.append([h.get("ip", ""), ", ".join(h.get("hostnames", [])) or "-",
                         ", ".join(map(str, h.get("open_ports", []))), h.get("org", "") or "-"])
        story.append(_styled_table(data))
    else:
        story.append(Paragraph("No IT hosts returned.", normal))

    # Subdomains
    story.append(Paragraph("Subdomains (Certificate Transparency)", h2))
    sub_list = subdomains.get("subdomains", [])
    story.append(Paragraph(html.escape(", ".join(sub_list[:80]) or "None found."), normal))
    if len(sub_list) > 80:
        story.append(Paragraph(f"...and {len(sub_list) - 80} more (see JSON/CSV export).", sub_style))

    # Legacy paths
    story.append(Paragraph("Legacy / Sensitive Archived Paths", h2))
    flagged = wayback.get("flagged_sensitive_paths", [])
    if flagged:
        data = [["URL", "First Seen"]]
        for u in flagged[:30]:
            data.append([u.get("original", ""), u.get("timestamp", "")])
        story.append(_styled_table(data, col_widths=[4.5 * inch, 1.3 * inch]))
    else:
        story.append(Paragraph("None flagged.", normal))

    # Breach exposure
    story.append(Paragraph("Breach Exposure", h2))
    breached = breach_data.get("breached_accounts", [])
    if breached:
        names = [b if isinstance(b, str) else b.get("Name", "-") for b in breached]
        story.append(Paragraph(html.escape(", ".join(names)), normal))
    else:
        story.append(Paragraph("No domain-wide breach exposure returned (or HIBP not configured).", normal))

    story.append(Spacer(1, 20))
    story.append(Paragraph(
        "Passive OSINT only -- no traffic was sent to the target's own infrastructure or "
        "OT/ICS devices. For authorized security assessment use only. Validate all findings "
        "manually before acting on them.", sub_style))

    doc.build(story)
    return path


def _styled_table(data, col_widths=None):
    cell_style = ParagraphStyle("CellX", fontSize=7.5, leading=9)
    header_style = ParagraphStyle("HeaderX", fontSize=7.5, leading=9, fontName="Helvetica-Bold")
    wrapped = [
        [Paragraph(html.escape(str(cell)), header_style if r == 0 else cell_style) for cell in row]
        for r, row in enumerate(data)
    ]
    t = Table(wrapped, hAlign="LEFT", colWidths=col_widths)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EDF2")),
        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    return t
