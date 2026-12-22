"""C11 human review workflow: reason-coded decisions, two-person Scam verification, no automatic final status."""
from __future__ import annotations

from sqlalchemy.orm import Session

from ..models import (Case, Domain, HumanReview, Indicator, PaymentRedFlag, RiskAssessment, RiskContribution, User,
                      WebsiteCapture, WebsiteClassification, WebsiteFinding, utcnow)
from .audit import audit
from .intel import set_domain_status

REASON_CODES = ["EVIDENCE_SUPPORTS", "EVIDENCE_INSUFFICIENT", "MATCHES_KNOWN_SCAM_PATTERN", "LEGITIMATE_BUSINESS_VERIFIED",
                "OFFICIAL_DOMAIN", "FALSE_POSITIVE_DETECTOR", "TECHNICAL_LINK_ONLY", "NEEDS_ASSISTED_CAPTURE", "OTHER_SEE_REMARKS"]
FINDING_ACTIONS = {"ACCEPT": "ACCEPTED", "REJECT": "REJECTED", "MODIFY": "MODIFIED", "FURTHER_EXAMINATION": "NEEDS_FURTHER",
                   "BENIGN_FALSE_POSITIVE": "FALSE_POSITIVE"}


class ReviewError(ValueError):
    pass


def _evidence_version(db: Session, case: Case) -> str:
    from ..models import EvidenceManifest
    m = db.query(EvidenceManifest).filter_by(capture_id=case.capture_id).order_by(EvidenceManifest.id.desc()).first()
    return m.manifest_sha256 if m else ""


def _log(db: Session, case: Case, user: User, ttype: str, tid: int | None, action: str, reason: str, remarks: str):
    if reason not in REASON_CODES:
        raise ReviewError(f"reason_code must be one of {REASON_CODES}")
    if reason == "OTHER_SEE_REMARKS" and not remarks.strip():
        raise ReviewError("Remarks are required with OTHER_SEE_REMARKS")
    h = HumanReview(case_id=case.id, target_type=ttype, target_id=tid, action=action, reason_code=reason, remarks=remarks,
                    actor_id=user.id, evidence_version=_evidence_version(db, case))
    db.add(h)
    audit(db, user.username, f"REVIEW_{action}", f"case:{case.id}", {"target": ttype, "id": tid, "reason": reason, "remarks": remarks[:300],
                                                                      "evidence_version": h.evidence_version})
    case.updated_at = utcnow()
    if case.review_step == "PENDING_REVIEW":
        case.review_step = "EVIDENCE_REVIEW"
    return h


def review_item(db: Session, case: Case, user: User, ttype: str, tid: int, action: str, reason: str, remarks: str = "",
                new_value: str | None = None):
    if action not in FINDING_ACTIONS:
        raise ReviewError(f"action must be one of {list(FINDING_ACTIONS)}")
    model = {"finding": WebsiteFinding, "red_flag": PaymentRedFlag, "classification": WebsiteClassification, "indicator": Indicator}.get(ttype)
    if not model:
        raise ReviewError("Unknown target type")
    obj = db.get(model, tid)
    if obj is None:
        raise ReviewError("Target not found")
    cap = getattr(obj, "capture_id", None)
    if ttype == "indicator":
        if obj.complaint_id != case.complaint_id:
            raise ReviewError("Indicator does not belong to this case's complaint")
        obj.needs_review = action not in ("ACCEPT",)
    elif cap != case.capture_id:
        raise ReviewError("Target does not belong to this case")
    state = FINDING_ACTIONS[action]
    if ttype == "red_flag":
        obj.human_state = {"ACCEPT": "CONFIRMED", "REJECT": "REJECTED"}.get(action, state)
    elif ttype == "classification":
        if action == "ACCEPT":
            obj.status = "CONFIRMED"
        elif action == "REJECT":
            obj.status = "REJECTED"
        elif action == "MODIFY":
            if not new_value:
                raise ReviewError("new_value (replacement label) required for MODIFY")
            obj.label = new_value[:120]
            obj.status = "CONFIRMED"
    elif ttype == "finding":
        obj.human_state = state
    _log(db, case, user, ttype, tid, action, reason, remarks + (f" [new value: {new_value}]" if new_value else ""))


def confirm_suspicious(db: Session, case: Case, user: User, reason: str, remarks: str = ""):
    if case.status not in ("Needs Attention", "Safe"):
        raise ReviewError(f"Cannot move {case.status} → Suspicious")
    case.status = "Suspicious"
    _log(db, case, user, "case", case.id, "CONFIRM_SUSPICIOUS", reason, remarks)


def propose_scam(db: Session, case: Case, user: User, reason: str, remarks: str = ""):
    if case.status != "Suspicious":
        raise ReviewError("Only a case already confirmed Suspicious can be proposed as Scam")
    if case.review_step == "PENDING_VERIFICATION":
        raise ReviewError("Already awaiting verification")
    case.proposed_by = user.id
    case.review_step = "PENDING_VERIFICATION"
    case.human_verification = "Pending"
    _log(db, case, user, "case", case.id, "PROPOSE_SCAM", reason, remarks)


def independent_families(db: Session, case: Case) -> set[str]:
    ra = db.query(RiskAssessment).filter_by(capture_id=case.capture_id).order_by(RiskAssessment.id.desc()).first()
    if not ra:
        return set()
    return {c.evidence_family for c in db.query(RiskContribution).filter_by(assessment_id=ra.id, counted=True) if c.tier != "CONTEXTUAL"}


def verify_scam(db: Session, case: Case, user: User, reason: str, remarks: str = ""):
    if case.review_step != "PENDING_VERIFICATION" or case.proposed_by is None:
        raise ReviewError("No Scam proposal is awaiting verification")
    if case.proposed_by == user.id:
        raise ReviewError("An officer cannot verify their own proposal (two-person rule)")
    fams = independent_families(db, case)
    if len(fams) < 2:
        raise ReviewError(f"Scam requires at least two independent evidence types; found {len(fams)}: {sorted(fams)}")
    case.status, case.verified_by, case.human_verification = "Scam", user.id, "Confirmed"
    case.review_step = "VERIFIED"
    _log(db, case, user, "case", case.id, "VERIFY_SCAM", reason, remarks)
    cap = db.get(WebsiteCapture, case.capture_id)
    dom = db.get(Domain, cap.domain_id)
    audit(db, user.username, "SCAM_CONFIRMED_TWO_OFFICERS", f"case:{case.id}", {"proposer": case.proposed_by, "verifier": user.id, "domain": dom.name})


def reject_proposal(db: Session, case: Case, user: User, reason: str, remarks: str = ""):
    if case.review_step != "PENDING_VERIFICATION":
        raise ReviewError("No proposal awaiting verification")
    if case.proposed_by == user.id:
        raise ReviewError("An officer cannot decide on their own proposal")
    case.review_step, case.proposed_by, case.human_verification = "EVIDENCE_REVIEW", None, "Rejected"
    _log(db, case, user, "case", case.id, "REJECT_SCAM_PROPOSAL", reason, remarks)


def mark_safe(db: Session, case: Case, user: User, reason: str, remarks: str):
    if not remarks.strip():
        raise ReviewError("A note is required to mark Safe")
    case.status, case.human_verification, case.review_step = "Safe", "Rejected", "CLOSED_SAFE"
    _log(db, case, user, "case", case.id, "MARK_SAFE", reason, remarks)


def request_further(db: Session, case: Case, user: User, reason: str, remarks: str = ""):
    case.review_step = "NEEDS_FURTHER_EXAMINATION"
    _log(db, case, user, "case", case.id, "FURTHER_EXAMINATION", reason, remarks)


def reopen(db: Session, case: Case, user: User, reason: str, remarks: str):
    if case.status != "Scam":
        raise ReviewError("Only a Scam decision can be reopened")
    if not remarks.strip():
        raise ReviewError("Reason note required")
    case.status, case.review_step, case.human_verification, case.verified_by = "Needs Attention", "PENDING_REVIEW", "Pending", None
    _log(db, case, user, "case", case.id, "REOPEN", reason, remarks)


def set_remarks(db: Session, case: Case, user: User, remarks: str):
    case.remarks = remarks[:5000]
    audit(db, user.username, "CASE_REMARKS", f"case:{case.id}", {"len": len(remarks)})
