"""C10 reports (PDF / DOCX / CSV / XLSX) and the draft Section 79(3)(b) notice. All content is drawn from stored data and
carries evidence references. Spreadsheet cells are neutralised against formula injection."""
from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone

from docx import Document
from openpyxl import Workbook
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from ..models import (Case, Domain, EvidenceArtefact, EvidenceManifest, MonitoringAlert, MonitoringConfig, MonitoringSnapshot,
                      NoticeDraft, RiskAssessment, RiskContribution, WebsiteCapture)
from . import dossier

REPORT_TYPES = ["investigation_summary", "website_intelligence", "payment_intelligence", "evidence_manifest", "change_monitoring"]
DISCLAIMER = ("Investigation-support output. The priority score is not a probability of fraud or guilt. Technical correlations are not proof "
              "of common ownership. Decisions rest with authorised human officers. No admissibility is claimed automatically.")


def safe_cell(v):
    """Neutralise spreadsheet formula injection (CSV/XLSX): prefix dangerous leading characters with an apostrophe."""
    if isinstance(v, (int, float)) or v is None:
        return v
    s = v if isinstance(v, str) else json.dumps(v, default=str, ensure_ascii=False)
    s = "".join(ch for ch in s if ch == "\n" or ch == "\t" or ord(ch) >= 32)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def to_csv(headers: list[str], rows: list[list]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([safe_cell(h) for h in headers])
    for r in rows:
        w.writerow([safe_cell(c) for c in r])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def to_xlsx(sheets: dict[str, tuple[list[str], list[list]]]) -> bytes:
    wb = Workbook()
    wb.remove(wb.active)
    for name, (headers, rows) in sheets.items():
        ws = wb.create_sheet(re.sub(r'[\[\]:*?/\\]', '', name).strip()[:31] or 'Sheet')
        ws.append([safe_cell(h) for h in headers])
        for r in rows:
            ws.append([safe_cell(c) for c in r])
        for c in ws[1]:
            c.font = c.font.copy(bold=True)
    b = io.BytesIO()
    wb.save(b)
    return b.getvalue()


# ----------------------------------------------------------------- report content model
def _kv(d: dict) -> list[list]:
    out = []
    for k, v in d.items():
        out.append([k.replace("_", " ").title(), v if isinstance(v, (str, int, float)) or v is None else json.dumps(v, default=str, ensure_ascii=False)])
    return out


def content(db: Session, case: Case, rtype: str) -> dict:
    """Returns {title, sections:[{heading, rows:[[k,v]..]} | {heading, table:{headers,rows}}], references:[...]}"""
    d = dossier.build(db, case)
    cap = db.get(WebsiteCapture, case.capture_id)
    arts = db.query(EvidenceArtefact).filter_by(capture_id=cap.id).order_by(EvidenceArtefact.id).all()
    refs = [f"E{a.id} {a.kind} sha256:{a.sha256}" for a in arts]
    ra = dossier.latest_assessment(db, cap.id)
    contribs = db.query(RiskContribution).filter_by(assessment_id=ra.id).all() if ra else []
    secs = []
    syn = "SYNTHETIC DATA — fictional demonstration record. " if d["synthetic"] else ""
    if rtype == "investigation_summary":
        keys = ["complaint_id", "url", "final_url", "domain", "domain_status", "blacklist_status", "domain_age_days", "website_type", "payment_mode",
                "payment_gateway", "illegal_unauthorised_gateway_indicator", "applicable_criteria", "triggered_criteria", "red_flag_percentage",
                "payment_risk_score", "overall_risk_level", "investigation_priority", "human_verification", "case_status", "action_recommended",
                "captured_at", "access_state"]
        secs.append({"heading": "What did we observe?", "rows": _kv({k: d[k] for k in keys})})
        secs.append({"heading": "What evidence supports it? Why does it matter?", "table": {
            "headers": ["Indicator", "Dimension", "Tier", "Original w", "Effective w", "Detector conf.", "Counted", "Marginal pts", "Evidence", "Reason"],
            "rows": [[c.indicator_id, c.dimension, c.tier, c.original_weight, c.effective_weight, c.detector_confidence, "yes" if c.counted else "no",
                      c.contribution, f"E{c.evidence_id}" if c.evidence_id else "—", c.reason] for c in contribs]}})
        secs.append({"heading": "Not assessed / coverage", "rows": _kv({"dimension_scores": d["dimension_scores"], "not_assessed": d["coverage"].get("not_assessed_checks", []),
                                                                         "floors_applied": d["floors_applied"]})})
        secs.append({"heading": "Recommended classification (for officer decision)", "table": {"headers": ["Label", "Status", "Signal kinds"],
                     "rows": [[f["label"], f["status"], ", ".join(f["signal_kinds"])] for f in d["fraud_type"]]}})
        secs.append({"heading": "What should an authorised officer review next?", "rows": [["Action recommended", d["action_recommended"]],
                     ["Human verification", d["human_verification"]], ["Reviewer remarks", d["reviewer_remarks"] or "—"]]})
    elif rtype == "website_intelligence":
        secs.append({"heading": "Website", "rows": _kv({k: d[k] for k in ["url", "final_url", "domain", "access_state", "access_detail", "captured_at", "website_type",
                                                                         "domain_status", "blacklist_status", "blacklist_source", "domain_age_days", "hosting_ip"]})})
        secs.append({"heading": "Redirect chain", "table": {"headers": ["URL", "Status", "Location"], "rows": [[h.get("url"), h.get("status"), h.get("location", "")] for h in cap.redirect_chain]}})
        secs.append({"heading": "Forms and interfaces (direct observation)", "table": {"headers": ["Action", "Method", "Fields", "Password", "Card fields"],
                     "rows": [[f["action"], f["method"], ", ".join(x["name"] or x["type"] for x in f["fields"]), f["has_password"], f["has_card_fields"]] for f in cap.forms]}})
        secs.append({"heading": "Visible claims", "table": {"headers": ["Claim", "Text"], "rows": [[c["claim"], c["text"]] for c in cap.claims]}})
        secs.append({"heading": "Website red flags", "table": {"headers": ["Indicator", "Tier", "Reason"], "rows": [[x["id"], x["tier"], x["reason"]] for x in d["website_red_flags"]["list"]]}})
    elif rtype == "payment_intelligence":
        from ..models import PaymentMethod, PaymentRedFlag
        ms = db.query(PaymentMethod).filter_by(capture_id=cap.id).all()
        fl = db.query(PaymentRedFlag).filter_by(capture_id=cap.id).order_by(PaymentRedFlag.flag_no).all()
        secs.append({"heading": "Payment summary", "rows": _kv({k: d[k] for k in ["payment_mode", "payment_gateway", "gateway_domain", "anonymous_transfer", "suspicious_payment",
                                                                              "illegal_unauthorised_gateway_indicator", "gateway_indicator_reason", "applicable_criteria",
                                                                              "triggered_criteria", "red_flag_percentage", "payment_risk_score"]})})
        secs.append({"heading": "Payment methods", "table": {"headers": ["Mode", "Identifier", "Gateway", "Gateway domain", "Beneficiary", "Method", "Confidence", "In image"],
                     "rows": [[m.mode, m.identifier, m.gateway, m.gateway_domain, m.beneficiary, m.detection_method, m.confidence, m.in_image] for m in ms]}})
        secs.append({"heading": "16 payment red flags", "table": {"headers": ["#", "Flag", "State", "Weight", "Confidence", "Reason"],
                     "rows": [[f.flag_no, f.name, f.state, f.weight, f.confidence, f.reason] for f in fl]}})
    elif rtype == "evidence_manifest":
        m = db.query(EvidenceManifest).filter_by(capture_id=cap.id).order_by(EvidenceManifest.id.desc()).first()
        secs.append({"heading": "Manifest", "rows": [["Manifest SHA-256", m.manifest_sha256 if m else "—"], ["Artefacts", len(arts)]]})
        secs.append({"heading": "Artefacts", "table": {"headers": ["ID", "Kind", "SHA-256", "Size", "Parent", "Captured at", "Method"],
                     "rows": [[a.id, a.kind, a.sha256, a.size, a.parent_id or "—", a.captured_at.isoformat(), a.method] for a in arts]}})
    elif rtype == "change_monitoring":
        cfgs = db.query(MonitoringConfig).filter_by(domain_id=cap.domain_id).all()
        rows = []
        for c in cfgs:
            for al in db.query(MonitoringAlert).filter_by(config_id=c.id).order_by(MonitoringAlert.id).all():
                for ch in al.changes:
                    rows.append([al.created_at.isoformat(), al.severity, ch["field"], ch["before"], ch["after"], ch.get("note", ""),
                                 f"snapshot {al.before_snapshot_id} → {al.after_snapshot_id}"])
        secs.append({"heading": "Monitoring changes", "table": {"headers": ["At", "Severity", "Field", "Before", "After", "Note", "Evidence"], "rows": rows}})
    else:
        raise ValueError("unknown report type")
    secs.append({"heading": "Evidence references", "rows": [[r, ""] for r in refs]})
    return {"title": f"NETRA — {rtype.replace('_', ' ').title()} — case {case.id}", "banner": syn + DISCLAIMER, "sections": secs,
            "generated_at": datetime.now(timezone.utc).isoformat()}


def render_pdf(c: dict) -> bytes:
    st = getSampleStyleSheet()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, title=c["title"])
    esc = lambda s: str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")  # noqa: E731
    el = [Paragraph(esc(c["title"]), st["Title"]), Paragraph(esc(c["banner"]), st["Italic"]), Spacer(1, 8)]
    for s in c["sections"]:
        el.append(Paragraph(esc(s["heading"]), st["Heading2"]))
        if "rows" in s:
            data = [[Paragraph(esc(k), st["BodyText"]), Paragraph(esc(v), st["BodyText"])] for k, v in s["rows"]]
            widths = [150, 330]
        else:
            h = s["table"]["headers"]
            data = [[Paragraph(f"<b>{esc(x)}</b>", st["BodyText"]) for x in h]] + [[Paragraph(esc(v), st["BodyText"]) for v in r] for r in s["table"]["rows"]]
            widths = [480 / len(h)] * len(h)
        if len(data) == 1 and "table" in s:
            el.append(Paragraph("None recorded.", st["BodyText"]))
            continue
        t = Table(data, colWidths=widths, repeatRows=1 if "table" in s else 0)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("FONTSIZE", (0, 0), (-1, -1), 7)]))
        el += [t, Spacer(1, 8)]
    doc.build(el)
    return buf.getvalue()


def render_docx(c: dict) -> bytes:
    doc = Document()
    doc.add_heading(c["title"], 0)
    doc.add_paragraph(c["banner"]).italic = True
    for s in c["sections"]:
        doc.add_heading(s["heading"], 2)
        if "rows" in s:
            t = doc.add_table(rows=0, cols=2)
            t.style = "Table Grid"
            for k, v in s["rows"]:
                r = t.add_row().cells
                r[0].text, r[1].text = str(k), str(v)
        else:
            h = s["table"]["headers"]
            if not s["table"]["rows"]:
                doc.add_paragraph("None recorded.")
                continue
            t = doc.add_table(rows=1, cols=len(h))
            t.style = "Table Grid"
            for i, x in enumerate(h):
                t.rows[0].cells[i].text = x
            for row in s["table"]["rows"]:
                cells = t.add_row().cells
                for i, v in enumerate(row):
                    cells[i].text = str(v)
    b = io.BytesIO()
    doc.save(b)
    return b.getvalue()


def render_tabular(c: dict) -> tuple[list[str], list[list]]:
    rows: list[list] = []
    for s in c["sections"]:
        if "rows" in s:
            for k, v in s["rows"]:
                rows.append([s["heading"], k, v])
        else:
            for r in s["table"]["rows"]:
                rows.append([s["heading"], " | ".join(str(x) for x in r)])
    return ["Section", "Item", "Value"], [r + [""] * (3 - len(r)) for r in rows]


def export(db: Session, case: Case, rtype: str, fmt: str) -> tuple[bytes, str, str]:
    c = content(db, case, rtype)
    name = f"netra_{rtype}_case{case.id}"
    if fmt == "pdf":
        return render_pdf(c), "application/pdf", name + ".pdf"
    if fmt == "docx":
        return render_docx(c), "application/vnd.openxmlformats-officedocument.wordprocessingml.document", name + ".docx"
    if fmt == "csv":
        h, r = render_tabular(c)
        return to_csv(h, r), "text/csv", name + ".csv"
    if fmt == "xlsx":
        sheets = {"Summary": render_tabular(c)}
        for s in c["sections"]:
            if "table" in s and s["table"]["rows"]:
                sheets[s["heading"][:28]] = (s["table"]["headers"], s["table"]["rows"])
        return to_xlsx(sheets), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", name + ".xlsx"
    raise ValueError("format must be pdf, docx, csv or xlsx")


# ----------------------------------------------------------------- monitoring export
def monitoring_export(db: Session, fmt: str, config_id: int | None = None) -> tuple[bytes, str, str]:
    q = db.query(MonitoringAlert)
    if config_id:
        q = q.filter_by(config_id=config_id)
    alerts = q.order_by(MonitoringAlert.id).all()
    headers = ["Alert ID", "Domain", "Detected at", "Severity", "Field", "Before", "After", "Note", "Before snapshot", "After snapshot", "Evidence (after)"]
    rows = []
    for a in alerts:
        cfg = db.get(MonitoringConfig, a.config_id)
        dom = db.get(Domain, cfg.domain_id)
        after = db.get(MonitoringSnapshot, a.after_snapshot_id)
        for ch in a.changes:
            rows.append([a.id, dom.name, a.created_at.isoformat(), a.severity, ch["field"], ch["before"], ch["after"], ch.get("note", ""),
                         a.before_snapshot_id, a.after_snapshot_id, f"E{after.evidence_id}"])
    if fmt == "csv":
        return to_csv(headers, rows), "text/csv", "netra_monitoring_alerts.csv"
    snaps = db.query(MonitoringSnapshot).order_by(MonitoringSnapshot.id)
    if config_id:
        snaps = snaps.filter_by(config_id=config_id)
    srows = [[s.id, s.config_id, s.taken_at.isoformat(), s.availability_state, s.http_status, s.ips, s.content_sha256, s.payment_ids, s.blacklist_status, s.tls] for s in snaps]
    return (to_xlsx({"Alerts": (headers, rows), "Snapshots": (["ID", "Config", "Taken at", "Availability", "HTTP", "IPs", "Content SHA-256", "Payment IDs", "Blacklist", "TLS"], srows)}),
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "netra_monitoring_alerts.xlsx")


# ----------------------------------------------------------------- notice draft
NOTICE_TEMPLATE = """DRAFT — NOT ISSUED — REQUIRES APPROVAL OF AN AUTHORISED DIG-LEVEL OFFICER
{synthetic}
NOTICE UNDER SECTION 79(3)(b) OF THE INFORMATION TECHNOLOGY ACT, 2000 (draft for review by legal authority)

To: The Grievance / Nodal Officer, [INTERMEDIARY NAME — to be completed]
Date: [to be completed on approval]
Reference: NETRA case {case_id} / Complaint {complaint}

Subject: Request to expeditiously remove or disable access to unlawful content identified at {domain}

1. The undersigned, an authorised officer of [UNIT — to be completed], has reviewed material relating to the following resource:
   URL observed: {url}
   Final URL: {final_url}
   Observed at: {captured_at}
2. Evidence preserved (SHA-256): manifest {manifest_sha}. Artefacts listed in the attached evidence manifest.
3. Observations recorded by officers (human-verified status: {status}; verified by two officers: {two}):
{observations}
4. This draft is based on evidence-linked indicators. Priority score {priority} is an investigation-support aid, not a finding of guilt.
5. You are requested to take action in accordance with Section 79(3)(b) and applicable rules, having regard to the above.

[Signature block — authorised officer]    [Approval — DIG-level approver]

NOTE FOR REVIEWER: Legal templates and procedures must be reviewed and approved by the department's legal authorities before use.
This text is machine-assembled from stored case data; it has not been sent and cannot be sent from NETRA.
"""


def build_notice(db: Session, case: Case) -> str:
    d = dossier.build(db, case)
    m = db.query(EvidenceManifest).filter_by(capture_id=case.capture_id).order_by(EvidenceManifest.id.desc()).first()
    obs = "\n".join(f"   - {f['name']}: {f['reason']}" for f in d["payment_red_flags"]["list"]) + "\n" + \
          "\n".join(f"   - {f['description']}: {f['reason']}" for f in d["website_red_flags"]["list"])
    return NOTICE_TEMPLATE.format(synthetic="SYNTHETIC DEMONSTRATION — FICTIONAL DOMAIN" if d["synthetic"] else "", case_id=case.id,
                                  complaint=d["complaint_id"] or "n/a", domain=d["domain"], url=d["url"], final_url=d["final_url"],
                                  captured_at=d["captured_at"], manifest_sha=m.manifest_sha256 if m else "n/a", status=case.status,
                                  two="yes" if case.status == "Scam" and case.verified_by else "no", observations=obs.strip() or "   (none)",
                                  priority=d["investigation_priority"])


def notice_export(n: NoticeDraft, fmt: str) -> tuple[bytes, str, str]:
    if fmt == "docx":
        doc = Document()
        for line in n.body.split("\n"):
            doc.add_paragraph(line)
        b = io.BytesIO()
        doc.save(b)
        return b.getvalue(), "application/vnd.openxmlformats-officedocument.wordprocessingml.document", f"notice_draft_{n.id}.docx"
    if fmt == "pdf":
        st = getSampleStyleSheet()
        buf = io.BytesIO()
        SimpleDocTemplate(buf, pagesize=A4).build([Paragraph(l.replace("&", "&amp;").replace("<", "&lt;") or "&nbsp;", st["BodyText"]) for l in n.body.split("\n")])
        return buf.getvalue(), "application/pdf", f"notice_draft_{n.id}.pdf"
    raise ValueError("notice formats: docx, pdf")
