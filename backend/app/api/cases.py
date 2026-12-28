import io
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import (Case, Complaint, CorrelationEdge, Domain, Enrichment, EvidenceArtefact, HumanReview, Indicator, InfrastructureEntity,
                      LLMExtraction, NoticeDraft, PaymentMethod, PaymentRedFlag, RiskAssessment, RiskContribution, User, WebsiteCapture,
                      WebsiteClassification, WebsiteFinding)
from ..security import require
from ..ser import row, rows
from ..services import dossier, evidence as ev, htmlanalysis, reports, review as rv
from ..services.audit import audit
from ..services.investigate import investigate
from ..services.ssrf import SSRFBlocked, validate_url
from .deps import get_case
from .pagination import paginate

router = APIRouter(prefix="/api", tags=["cases"])


class InvestigateIn(BaseModel):
    url: str = Field(min_length=4, max_length=2000)
    complaint_id: int | None = None


@router.post("/investigations")
def start(body: InvestigateIn, db: Session = Depends(get_db), user: User = Depends(require("inspect"))):
    url = body.url if "://" in body.url else "http://" + body.url
    cm = db.get(Complaint, body.complaint_id) if body.complaint_id else None
    try:
        validate_url(url)  # fail fast with a clear message; inspector re-validates every hop
    except SSRFBlocked as e:
        if e.code != "DNS_FAILURE":
            raise HTTPException(422, f"URL refused by safety policy: {e.reason}")
    try:
        cap = investigate(db, url, complaint=cm, actor=user.username, user_id=user.id)
    except ValueError as e:
        db.rollback()
        raise HTTPException(409, str(e))
    db.commit()
    case = db.query(Case).filter_by(capture_id=cap.id).first()
    return {"case_id": case.id, "capture_id": cap.id, "access_state": cap.access_state}


@router.get("/cases")
def cases(status: str = "", level: str = "", pending: bool = False, page: int = 1, size: int = 50, db: Session = Depends(get_db),
          _: User = Depends(require("read"))):
    q = db.query(Case)
    if status:
        q = q.filter(Case.status == status)
    if pending:
        q = q.filter(Case.review_step.in_(["PENDING_REVIEW", "EVIDENCE_REVIEW", "PENDING_VERIFICATION", "NEEDS_FURTHER_EXAMINATION"]), Case.status != "Safe")
    items = q.order_by(Case.id.desc()).offset((max(page, 1) - 1) * size).limit(min(size, 200)).all()
    out = []
    for c in items:
        cap = db.get(WebsiteCapture, c.capture_id)
        dom = db.get(Domain, cap.domain_id)
        ra = dossier.latest_assessment(db, cap.id)
        if level and (not ra or ra.level != level):
            continue
        out.append({"case_id": c.id, "capture_id": cap.id, "domain": dom.name, "url": cap.original_url, "access_state": cap.access_state,
                    "status": c.status, "review_step": c.review_step, "human_verification": c.human_verification, "domain_status": dom.status,
                    "blacklist_status": dom.blacklist_status, "priority": ra.priority if ra else None, "level": ra.level if ra else "NOT ASSESSED",
                    "action_recommended": c.action_recommended, "synthetic": c.is_synthetic, "captured_at": cap.captured_at.isoformat()})
    return out


@router.get("/cases/{cid}")
def case_detail(cid: int, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    case = get_case(db, cid)
    cap = db.get(WebsiteCapture, case.capture_id)
    dom = db.get(Domain, cap.domain_id)
    cm = db.get(Complaint, cap.complaint_id) if cap.complaint_id else None
    ra = dossier.latest_assessment(db, cap.id)
    d = dossier.build(db, case)
    inds = db.query(Indicator).filter_by(complaint_id=cm.id).order_by(Indicator.source_field, Indicator.span_start).all() if cm else []
    llm = db.query(LLMExtraction).filter_by(complaint_id=cm.id).order_by(LLMExtraction.id.desc()).first() if cm else None
    arts = db.query(EvidenceArtefact).filter_by(capture_id=cap.id).order_by(EvidenceArtefact.id).all()
    edges = []
    for e in db.query(CorrelationEdge).filter_by(domain_id=dom.id):
        ent = db.get(InfrastructureEntity, e.entity_id)
        others = [db.get(Domain, x.domain_id).name for x in db.query(CorrelationEdge).filter(CorrelationEdge.entity_id == ent.id, CorrelationEdge.domain_id != dom.id)]
        edges.append({"relation": e.relation, "kind": ent.kind, "value": ent.value, "shared_with": sorted(set(others)), "note": e.note,
                      "class": e.observation_class})
    return {
        "dossier": d,
        "complaint": row(cm) if cm else None, "indicators": rows(inds), "llm": row(llm) if llm else None,
        "capture": {**row(cap, exclude=("visible_text", "analysis")), "visible_text": cap.visible_text[:6000],
                    "analysis_summary": {k: cap.analysis.get(k) for k in ("title", "contacts", "trackers", "gateways_seen", "favicon_sha256", "dom_signature_sha256",
                                                                         "css_class_set_sha256", "form_signatures", "payment_interface_fingerprint",
                                                                         "text_sha256", "html_sha256", "screenshot_dhash", "captcha_widget", "uses_obfuscation_markers",
                                                                         "static_code_observations", "page_injection_text", "scripts", "download")}},
        "domain": row(dom),
        "enrichment": rows(db.query(Enrichment).filter_by(capture_id=cap.id)),
        "payment_methods": rows(db.query(PaymentMethod).filter_by(capture_id=cap.id)),
        "red_flags": rows(db.query(PaymentRedFlag).filter_by(capture_id=cap.id).order_by(PaymentRedFlag.flag_no)),
        "findings": rows(db.query(WebsiteFinding).filter_by(capture_id=cap.id)),
        "classifications": rows(db.query(WebsiteClassification).filter_by(capture_id=cap.id)),
        "risk": {"assessment": row(ra) if ra else None, "contributions": rows(db.query(RiskContribution).filter_by(assessment_id=ra.id)) if ra else []},
        "evidence": rows(arts), "correlation": edges,
        "reviews": rows(db.query(HumanReview).filter_by(case_id=cid).order_by(HumanReview.id)),
        "notices": rows(db.query(NoticeDraft).filter_by(case_id=cid)),
    }


@router.get("/cases/{cid}/compare/{other}")
def compare(cid: int, other: int, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    a, b = get_case(db, cid), get_case(db, other)
    ca, cb = db.get(WebsiteCapture, a.capture_id), db.get(WebsiteCapture, b.capture_id)
    return {"a": {"case_id": a.id, "url": ca.original_url, "screenshot_evidence_id": ca.screenshot_evidence_id},
            "b": {"case_id": b.id, "url": cb.original_url, "screenshot_evidence_id": cb.screenshot_evidence_id},
            "similarities": htmlanalysis.compare(ca.analysis, cb.analysis),
            "legend": {"DIRECT": "observed", "STATIC_CODE": "read from code", "DERIVED": "computed similarity", "TECHNICAL_CORRELATION": "shared technical artefact; not proof of ownership"}}


class ReviewIn(BaseModel):
    target_type: str
    target_id: int
    action: str
    reason_code: str
    remarks: str = Field("", max_length=4000)
    new_value: str | None = Field(None, max_length=120)


class Reason(BaseModel):
    reason_code: str
    remarks: str = Field("", max_length=4000)


def _do(db, fn, *a):
    try:
        fn(*a)
    except rv.ReviewError as e:
        db.rollback()
        raise HTTPException(422, str(e))
    db.commit()
    return {"ok": True}


@router.post("/cases/{cid}/review")
def review_item(cid: int, b: ReviewIn, db: Session = Depends(get_db), user: User = Depends(require("review"))):
    return _do(db, rv.review_item, db, get_case(db, cid), user, b.target_type, b.target_id, b.action, b.reason_code, b.remarks, b.new_value)


@router.post("/cases/{cid}/confirm-suspicious")
def confirm_suspicious(cid: int, b: Reason, db: Session = Depends(get_db), user: User = Depends(require("confirm_suspicious"))):
    return _do(db, rv.confirm_suspicious, db, get_case(db, cid), user, b.reason_code, b.remarks)


@router.post("/cases/{cid}/propose-scam")
def propose_scam(cid: int, b: Reason, db: Session = Depends(get_db), user: User = Depends(require("propose_scam"))):
    return _do(db, rv.propose_scam, db, get_case(db, cid), user, b.reason_code, b.remarks)


@router.post("/cases/{cid}/verify-scam")
def verify_scam(cid: int, b: Reason, db: Session = Depends(get_db), user: User = Depends(require("verify_scam"))):
    return _do(db, rv.verify_scam, db, get_case(db, cid), user, b.reason_code, b.remarks)


@router.post("/cases/{cid}/reject-proposal")
def reject_proposal(cid: int, b: Reason, db: Session = Depends(get_db), user: User = Depends(require("verify_scam"))):
    return _do(db, rv.reject_proposal, db, get_case(db, cid), user, b.reason_code, b.remarks)


@router.post("/cases/{cid}/mark-safe")
def mark_safe(cid: int, b: Reason, db: Session = Depends(get_db), user: User = Depends(require("review"))):
    return _do(db, rv.mark_safe, db, get_case(db, cid), user, b.reason_code, b.remarks)


@router.post("/cases/{cid}/further-examination")
def further(cid: int, b: Reason, db: Session = Depends(get_db), user: User = Depends(require("review"))):
    return _do(db, rv.request_further, db, get_case(db, cid), user, b.reason_code, b.remarks)


@router.post("/cases/{cid}/reopen")
def reopen(cid: int, b: Reason, db: Session = Depends(get_db), user: User = Depends(require("reopen"))):
    return _do(db, rv.reopen, db, get_case(db, cid), user, b.reason_code, b.remarks)


class Remarks(BaseModel):
    remarks: str = Field(max_length=5000)


@router.put("/cases/{cid}/remarks")
def remarks(cid: int, b: Remarks, db: Session = Depends(get_db), user: User = Depends(require("review"))):
    return _do(db, rv.set_remarks, db, get_case(db, cid), user, b.remarks)


@router.get("/review/reason-codes")
def reason_codes(_: User = Depends(require("read"))):
    return rv.REASON_CODES


# ------------------------------------------------------------- evidence
@router.get("/evidence")
def evidence_list(response: Response, capture_id: int | None = None, page: int = 1, size: int = 100, limit: int | None = None,
                  offset: int | None = None, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    q = db.query(EvidenceArtefact)
    if capture_id:
        q = q.filter_by(capture_id=capture_id)
    return rows(paginate(q.order_by(EvidenceArtefact.id.desc()), response, limit=limit, offset=offset, page=page, size=size, max_size=500))


@router.get("/evidence/{eid}/content")
def evidence_content(eid: int, db: Session = Depends(get_db), user: User = Depends(require("read"))):
    a = db.get(EvidenceArtefact, eid)
    if not a:
        raise HTTPException(404, "Not found")
    data = ev.read(a)
    ev.custody(db, a.id, "VIEWED", user.username)
    db.commit()
    h = {"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox; default-src 'none'", "Content-Disposition": f'inline; filename="evidence_{a.id}"'}
    if a.kind == "screenshot":
        return Response(data, media_type="image/png", headers=h)
    if a.kind in ("html_raw", "dom_rendered", "monitoring_snapshot_html", "enrichment_bundle", "redirect_chain", "network_metadata"):
        return Response(data, media_type="text/plain; charset=utf-8", headers=h)  # never served as HTML: untrusted
    return Response(data, media_type="application/octet-stream", headers={**h, "Content-Disposition": f'attachment; filename="evidence_{a.id}.bin"'})


@router.post("/evidence/verify/{capture_id}")
def verify(capture_id: int, db: Session = Depends(get_db), user: User = Depends(require("read"))):
    r = ev.verify_capture(db, capture_id)
    ev.custody(db, None, "INTEGRITY_VERIFIED" if r["all_ok"] and r["custody_chain"]["ok"] else "INTEGRITY_FAILED", user.username, {"capture_id": capture_id})
    audit(db, user.username, "EVIDENCE_VERIFY", f"capture:{capture_id}", {"ok": r["all_ok"], "chain_ok": r["custody_chain"]["ok"]})
    db.commit()
    return r


@router.get("/evidence/custody/log")
def custody_log(capture_id: int | None = None, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    from ..models import CustodyEvent
    q = db.query(CustodyEvent).order_by(CustodyEvent.id.desc()).limit(500)
    items = rows(q)
    if capture_id:
        ids = {a.id for a in db.query(EvidenceArtefact).filter_by(capture_id=capture_id)}
        items = [i for i in items if i["evidence_id"] in ids or i["evidence_id"] is None]
    return {"chain": ev.verify_custody_chain(db), "events": items}


@router.get("/evidence/export/{capture_id}")
def export_zip(capture_id: int, db: Session = Depends(get_db), user: User = Depends(require("evidence_export"))):
    data = ev.export_zip(db, capture_id, user.username)
    audit(db, user.username, "EVIDENCE_EXPORT", f"capture:{capture_id}")
    db.commit()
    return Response(data, media_type="application/zip", headers={"Content-Disposition": f'attachment; filename="netra_evidence_{capture_id}.zip"'})


# ------------------------------------------------------------- reports & notices
@router.get("/cases/{cid}/report/{rtype}.{fmt}")
def report(cid: int, rtype: str, fmt: str, db: Session = Depends(get_db), user: User = Depends(require("report"))):
    if rtype not in reports.REPORT_TYPES:
        raise HTTPException(404, "Unknown report type")
    try:
        data, mime, name = reports.export(db, get_case(db, cid), rtype, fmt)
    except ValueError as e:
        raise HTTPException(422, str(e))
    audit(db, user.username, "REPORT_GENERATED", f"case:{cid}", {"type": rtype, "format": fmt}, commit=True)
    return Response(data, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/cases/{cid}/report-preview/{rtype}")
def report_preview(cid: int, rtype: str, db: Session = Depends(get_db), _: User = Depends(require("report"))):
    if rtype not in reports.REPORT_TYPES:
        raise HTTPException(404, "Unknown report type")
    return reports.content(db, get_case(db, cid), rtype)


@router.post("/cases/{cid}/notice")
def create_notice(cid: int, db: Session = Depends(get_db), user: User = Depends(require("notice_draft"))):
    case = get_case(db, cid)
    if case.status != "Scam" or case.human_verification != "Confirmed":
        raise HTTPException(409, "A notice draft can only be prepared after two-officer verification of Scam status")
    n = NoticeDraft(case_id=cid, body=reports.build_notice(db, case), created_by=user.id)
    db.add(n)
    audit(db, user.username, "NOTICE_DRAFTED", f"case:{cid}")
    db.commit()
    return row(n)


@router.get("/notices")
def notices(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    return rows(db.query(NoticeDraft).order_by(NoticeDraft.id.desc()))


@router.post("/notices/{nid}/approve")
def approve_notice(nid: int, db: Session = Depends(get_db), user: User = Depends(require("approve_notice"))):
    n = db.get(NoticeDraft, nid)
    if not n:
        raise HTTPException(404, "Not found")
    if n.created_by == user.id:
        raise HTTPException(403, "Approver cannot be the drafter")
    n.status, n.approved_by = "APPROVED", user.id
    audit(db, user.username, "NOTICE_APPROVED", f"notice:{nid}", {"note": "Approval recorded. NETRA never transmits notices."})
    case = db.get(Case, n.case_id)
    cap = db.get(WebsiteCapture, case.capture_id)
    from ..services import intel
    intel.set_domain_status(db, db.get(Domain, cap.domain_id), "Previously Actioned", f"Notice {nid} approved by DIG-level officer", user.username)
    db.commit()
    return row(n)


@router.get("/notices/{nid}/export.{fmt}")
def export_notice(nid: int, fmt: str, db: Session = Depends(get_db), user: User = Depends(require("read"))):
    n = db.get(NoticeDraft, nid)
    if not n:
        raise HTTPException(404, "Not found")
    data, mime, name = reports.notice_export(n, fmt)
    return Response(data, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{name}"'})
