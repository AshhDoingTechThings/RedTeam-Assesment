"""Report renderers: JSON, HTML (Jinja2, autoescaped) and PDF (ReportLab, pure Python)."""
from __future__ import annotations

import io
import json
from html import escape
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    PageBreak,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

_env = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"),
                   autoescape=select_autoescape(["html", "j2"]))

SEV_COLORS = {"critical": "#7f1d1d", "high": "#b91c1c", "medium": "#c2410c", "low": "#a16207", "info": "#475569"}
NAVY = colors.HexColor("#0b1730")


def render_json(report: dict[str, Any]) -> bytes:
    return json.dumps(report, indent=2, default=str).encode()


def render_html(report: dict[str, Any]) -> bytes:
    return _env.get_template("report.html.j2").render(r=report).encode()


def _p(text: Any, style: ParagraphStyle) -> Paragraph:
    return Paragraph(escape(str(text if text is not None else "")).replace("\n", "<br/>"), style)


def render_pdf(r: dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    styles = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=styles["BodyText"], fontSize=9, leading=12, alignment=TA_LEFT)
    small = ParagraphStyle("small", parent=body, fontSize=8, leading=10, textColor=colors.HexColor("#475569"))
    h1 = ParagraphStyle("h1", parent=styles["Heading1"], fontSize=20, textColor=colors.white, leading=24)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], fontSize=13, textColor=NAVY, spaceBefore=10)
    h3 = ParagraphStyle("h3", parent=styles["Heading3"], fontSize=10.5, textColor=NAVY, spaceBefore=6)
    mono = ParagraphStyle("mono", parent=body, fontName="Courier", fontSize=7, leading=8.5)
    story: list[Any] = []

    def table(rows: list[list[Any]], widths: list[float] | None = None) -> Table:
        data = [[_p(c, body) if not isinstance(c, Paragraph) else c for c in row] for row in rows]
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                               ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP"), ("FONTSIZE", (0, 0), (-1, -1), 8)]))
        return t

    def sev(s: str) -> Paragraph:
        return Paragraph(f'<font color="{SEV_COLORS.get(s, "#475569")}"><b>{escape(s.upper())}</b></font>', body)

    c = r["cover"]
    mode = r["assessment_mode"]
    cover = Table([[Paragraph(escape(c["title"]), h1)],
                   [_p(f"Mode: {mode['label']}", ParagraphStyle("cvm", parent=body, textColor=colors.white))],
                   [_p(f"{c['organization']} · {c['project']}", ParagraphStyle("cv", parent=body,
                                                                               textColor=colors.white))],
                   [_p(f"{r['meta']['classification']} · Assessment {c['assessment_id']} · status {c['status']} · "
                       f"generated {r['meta']['generated_at'][:19]}",
                       ParagraphStyle("cv2", parent=small, textColor=colors.HexColor("#94a3b8")))]],
                  colWidths=[170 * mm])
    cover.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), NAVY), ("LEFTPADDING", (0, 0), (-1, -1), 14),
                               ("TOPPADDING", (0, 0), (0, 0), 40), ("BOTTOMPADDING", (0, -1), (-1, -1), 30)]))
    story += [cover, Spacer(1, 10)]

    es = r["executive_summary"]
    story += [Paragraph("2. Executive Summary", h2), _p(es.get("summary", ""), body), Spacer(1, 4),
              table([list(es["severity_counts"].keys()), [str(v) for v in es["severity_counts"].values()]])]
    for k in es.get("key_risks", [])[:8]:
        story.append(_p(f"• {k}", body))
    if es.get("ai_narrative"):
        ai = es["ai_narrative"]
        story += [Spacer(1, 4), _p(f"AI-generated narrative: {ai['notice']}", small), _p(ai["summary"], body)]

    ex = r["exposure_summary"]
    story += [Spacer(1, 4), Paragraph(f"Assessment mode: {escape(mode['label'])}", h3), _p(mode["description"], body),
              Paragraph("Confirmed vs suspected exposures", h3), _p(ex["statement"], small),
              table([["Confirmed (" + str(ex["confirmed_count"]) + ")", "Suspected / indicators ("
                      + str(ex["suspected_count"]) + ")"],
                     ["\n".join(x["title"] for x in ex["confirmed"]) or "None",
                      "\n".join(f"[{x['verification']}] {x['title']}" for x in ex["suspected"][:40]) or "None"]],
                    [85 * mm, 85 * mm])]

    s = r["scope"]
    story += [Paragraph("3. Assessment Scope", h2),
              table([["Field", "Value"], ["Environment", s["environment"]],
                     ["Authorized hosts", ", ".join(s["allowed_hosts"])],
                     ["Path prefixes", ", ".join(s["allowed_path_prefixes"])],
                     ["Excluded paths", ", ".join(s["excluded_paths"]) or "none"],
                     ["Categories", ", ".join(s["categories_selected"])],
                     ["Rate / budget", f"{s['rate_limit_rps']} req/s · {s['requests_used']} of "
                                       f"{s['request_budget']} requests used"]], [45 * mm, 125 * mm]),
              table([["Asset", "Type", "Identifier", "Criticality"]] +
                    [[a["name"], a["type"], a["identifier"], a["criticality"]] for a in s["assets"]])]

    bb = r.get("black_box")
    if bb:
        cx = bb["context"]
        story += [Paragraph("4. Black Box Context", h2),
                  table([["Field", "Value"], ["Target", cx["target"]],
                         ["Ownership verified", "No - passive public observation only"],
                         ["Requested by", cx["requested_by"]],
                         ["Validity", f"{str(cx['valid_from'])[:19]} → {str(cx['expires_at'])[:19]}"],
                         ["Scope signature", "valid" if cx["signature_valid"] else "INVALID"],
                         ["Rate / budget", f"{cx['rate_limit_rps']} req/s · {cx['request_budget']} requests · "
                                           "robots.txt respected"],
                         ["Acknowledgement", cx["acknowledgement"]]], [45 * mm, 125 * mm])]
    else:
        au = r["authorization"]
        story += [Paragraph("4. Authorization Details", h2),
                  table([["Field", "Value"], ["Authorization", au["id"]], ["Responsible", au["responsible"]],
                         ["Validity", f"{au['valid_from'][:19]} → {au['expires_at'][:19]}"],
                         ["Record hash", au["record_hash"]],
                         ["Signature", "valid" if au["signature_valid"] else "INVALID"],
                         ["Statement", au["statement"]]], [45 * mm, 125 * mm])]
        idents = r.get("full", {}).get("test_identities", [])
        story.append(table([["Test identity", "Role", "Auth type"]] +
                           [[i["name"], i["role"], i["auth_type"]] for i in idents])
                     if idents else _p("No test identities were used (unauthenticated testing only).", small))

    ar = r["architecture"]
    story += [Paragraph("5. Application Architecture", h2),
              _p(f"{ar['routes']} routes, {ar['api_operations']} API operations, {ar['forms']} forms observed. "
                 f"Technologies: {', '.join(ar['technologies']) or 'none identified'}.", body)]
    story += [Paragraph("6. Asset Inventory", h2)]
    if r["asset_inventory"]:
        story.append(table([["Kind", "Method", "Location"]] +
                           [[i["kind"], i["method"], i["location"]] for i in r["asset_inventory"][:80]],
                           [30 * mm, 20 * mm, 120 * mm]))
    else:
        story.append(_p("Discovery was not part of this assessment.", small))

    m = r["methodology"]
    story += [Paragraph("7. Testing Methodology", h2), _p("References: " + ", ".join(m["references"]), body),
              table([["Agent", "Tool", "Category", "Mode", "Status"]] +
                    [[t["agent"], t["tool"], t["category"], t["mode"] + (" (approval)" if t["requires_approval"]
                                                                         else ""),
                      t["status"] + (f" - {t['error']}" if t["error"] else "")] for t in m["tasks"]]),
              table([["Level", "Meaning"]] + [[k, v] for k, v in m["verification_levels"].items()],
                    [30 * mm, 140 * mm])]

    def flist(items: list[dict[str, Any]], empty: str) -> None:
        for f in items:
            story.append(_p(f"[{f['severity'].upper()} / {f['verification']} / {f['confidence']} confidence] "
                            f"{f['title']} - {f['endpoint']}", body))
        if not items:
            story.append(_p(empty, small))

    if bb:
        pas = bb["public_attack_surface"]
        story += [Paragraph("8. Public Attack Surface", h2),
                  _p(f"{len(pas['subdomains'])} certificate-transparency hostnames (recorded, never scanned), "
                     f"{len(pas['robots_disallow'])} robots.txt disallow rules, {len(bb['discovered_assets'])} "
                     "discovered assets.", body)]
        if pas["subdomains"]:
            story.append(table([["Hostname", "In scope", "Scanned"]] +
                               [[d["host"], "yes" if d["in_scope"] else "no", "no"] for d in pas["subdomains"][:60]]))
        story += [Paragraph("9. Technology Information", h2),
                  _p(", ".join(bb["technologies"]) or "No technologies fingerprinted.", body),
                  Paragraph("10. Public Endpoints", h2),
                  _p("\n".join(bb["public_endpoints"][:80]) or "No public endpoints recorded.", body),
                  Paragraph("11. Security Configuration Findings", h2)]
        flist(bb["security_configuration_findings"], "No configuration weaknesses observed.")
        story += [Paragraph("12. Exposure Indicators", h2),
                  _p("Recorded from public metadata; content was not retrieved. Not confirmed vulnerabilities.", small)]
        flist(bb["exposure_indicators"], "No exposure indicators observed.")
        story += [Paragraph("13. Confidence Levels and Unverified Observations", h2),
                  _p(" · ".join(f"{k}: {v}" for k, v in bb["confidence_levels"].items()) or "-", body)]
        flist(bb["unverified_observations"], "No unverified observations.")
        story.append(Paragraph("Recommended owner actions", h3))
        for i, x in enumerate(bb["recommended_owner_actions"], 1):
            story.append(_p(f"{i}. {x}", body))
    sections = () if bb else ((8, "Authentication Assessment", "authentication"),
                            (9, "Authorization Assessment", "authorization_assessment"),
                            (10, "API Security Assessment", "api_security"),
                            (11, "Database Security Assessment", "database_security"),
                            (12, "Data Exposure Assessment", "data_exposure"),
                            (13, "Infrastructure Assessment", "infrastructure"))
    for num, title, key in sections:
        sec = r[key]
        story.append(Paragraph(f"{num}. {title}", h2))
        if not sec["selected"]:
            story.append(_p("Not in scope of this assessment - UNTESTED.", body))
            continue
        story.append(table([["Category", "Coverage", "Findings", "Notes"]] +
                           [[cv["label"], cv["status"].replace("_", " "), str(cv["findings"]),
                             "; ".join(cv["reasons"])] for cv in sec["coverage"]],
                           [45 * mm, 30 * mm, 18 * mm, 77 * mm]))
        for f in sec["findings"]:
            story.append(_p(f"[{f['severity'].upper()} / {f['verification']}] {f['title']}", body))

    if r.get("full"):
        story.append(Paragraph("Authenticated assessment results", h3))
        flist(r["full"]["authenticated_results"], "No findings from authenticated identities.")
        story.append(Paragraph("Verified synthetic data access", h3))
        flist(r["full"]["verified_synthetic_data_access"],
              "No synthetic canary data was accessed by an unauthorized identity.")
    story += [PageBreak(), Paragraph("14. Vulnerability Register", h2)]
    if r["vulnerability_register"]:
        story.append(table([["Severity", "Title", "CVSS", "Verification", "Confidence"]] +
                           [[sev(v["severity"]), f"{v['title']}\n{v['endpoint']}", str(v["cvss_score"]),
                             v["verification"], v["confidence"]] for v in r["vulnerability_register"]],
                           [20 * mm, 90 * mm, 14 * mm, 25 * mm, 21 * mm]))
    else:
        story.append(_p("No findings were recorded in the tested areas.", body))

    story.append(Paragraph("15. Verified Evidence", h2))
    for f in r["findings"]:
        block: list[Any] = [Paragraph(f"{escape(f['severity'].upper())} · {escape(f['title'])}", h3),
                            table([["Field", "Value"], ["Verification", f"{f['verification']} / {f['confidence']}"
                                                        + (f" · {f['exposure_class']}" if f["exposure_class"] else "")],
                                   ["CVSS v3.1", f"{f['cvss_score']} {f['cvss_vector']}"],
                                   ["Endpoint", f["endpoint"]],
                                   *([["Affected URLs", ", ".join(f["affected_endpoints"][:20])]]
                                     if len(f.get("affected_endpoints") or []) > 1 else []), ["CWE / refs", f"{f['cwe']} {', '.join(f['references'])}"],
                                   ["Identity", f["testing_identity"] or "-"],
                                   ["Expected / observed", f"{f['expected_permission'] or '-'} / "
                                                           f"{f['observed_permission'] or '-'}"],
                                   ["Tool", f["tool"]]], [40 * mm, 130 * mm]),
                            _p(f["description"], body), _p("Business impact: " + f["business_impact"], body)]
        if f["reproduction"]:
            block.append(_p("Reproduction: " + " → ".join(f["reproduction"]), body))
        block.append(_p("Remediation: " + f["remediation"], body))
        for e in f["evidence"][:2]:
            block.append(_p(f"Evidence {e['kind']} · SHA-256 {e['sha256']}", small))
            block.append(Preformatted(json.dumps(e["preview"], indent=1, default=str)[:1800], mono, maxLineLength=110))
        story.append(KeepTogether(block[:3]))
        story.extend(block[3:])
        story.append(Spacer(1, 6))

    ra = r["risk_analysis"]
    story += [Paragraph("16. Risk Analysis", h2), _p(f"Highest validated risk score: {ra['max_risk']} / 10.", body)]
    if ra["top_risks"]:
        story.append(table([["Finding", "Risk", "Business impact"]] +
                           [[t["title"], str(t["risk_score"]), t["business_impact"]] for t in ra["top_risks"]],
                           [60 * mm, 15 * mm, 95 * mm]))
    story.append(Paragraph("17. Remediation Recommendations", h2))
    for x in r["remediation"] or [{"severity": "info", "title": "None", "remediation": "No remediation required."}]:
        story.append(_p(f"[{x['severity'].upper()}] {x['title']}: {x['remediation']}", body))
    story.append(Paragraph("18. Retest Results", h2))
    if r["retest"]:
        story.append(table([["Finding", "Result"]] + [[t["title"], t["result"]] for t in r["retest"]]))
    else:
        story.append(_p("This assessment is not a retest.", small))
    story += [Paragraph("19. Limitations", h2),
              table([["Category", "Coverage"]] + [[cv["label"], cv["status"].replace("_", " ")]
                                                  for cv in r["coverage"]], [100 * mm, 70 * mm])]
    for lim in r["limitations"]:
        story.append(_p(f"• {lim}", body))
    story += [Paragraph("20. Final Security Posture", h2),
              Paragraph(f"<b>{escape(r['posture']['rating'])}</b>", ParagraphStyle("pst", parent=body, fontSize=14)),
              _p(r["posture"]["statement"] + " (validated and confirmed findings in tested areas only)", body)]

    def footer(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(20 * mm, 10 * mm, f"{r['meta']['classification']} · {c['title'][:90]}")
        canvas.drawRightString(190 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm, topMargin=18 * mm,
                            bottomMargin=18 * mm, title=c["title"], author=r["meta"]["platform"])
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()


RENDERERS = {"json": (render_json, "application/json"), "html": (render_html, "text/html; charset=utf-8"),
             "pdf": (render_pdf, "application/pdf")}
