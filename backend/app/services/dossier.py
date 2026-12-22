"""Consolidated website investigation record (official Section C output fields) built only from stored data."""
from __future__ import annotations

from sqlalchemy.orm import Session

from ..models import (Case, Complaint, Domain, Enrichment, EvidenceArtefact, HumanReview, LLMExtraction, PaymentMethod, PaymentRedFlag,
                      RiskAssessment, RiskContribution, WebsiteCapture, WebsiteClassification, WebsiteFinding)
from .intel import domain_age_days


def _dt(x):
    return x.isoformat() if x else None


def latest_assessment(db: Session, capture_id: int) -> RiskAssessment | None:
    return db.query(RiskAssessment).filter_by(capture_id=capture_id).order_by(RiskAssessment.id.desc()).first()


def build(db: Session, case: Case) -> dict:
    cap = db.get(WebsiteCapture, case.capture_id)
    dom = db.get(Domain, cap.domain_id)
    cm = db.get(Complaint, cap.complaint_id) if cap.complaint_id else None
    ra = latest_assessment(db, cap.id)
    methods = db.query(PaymentMethod).filter_by(capture_id=cap.id).all()
    flags = db.query(PaymentRedFlag).filter_by(capture_id=cap.id).order_by(PaymentRedFlag.flag_no).all()
    contribs = db.query(RiskContribution).filter_by(assessment_id=ra.id).all() if ra else []
    cls = db.query(WebsiteClassification).filter_by(capture_id=cap.id).all()
    enr = db.query(Enrichment).filter_by(capture_id=cap.id).all()
    ips = sorted({x for e in enr if e.kind == "dns" for x in e.data.get("A", [])})
    hosting = next((e.data for e in enr if e.kind == "hosting" and e.data.get("provider")), {})
    asn = next((e.data.get("asn") for e in enr if e.kind == "asn" and e.data.get("asn")), None)
    age = domain_age_days(db, dom)
    ev_count = db.query(EvidenceArtefact).filter_by(capture_id=cap.id).count()
    modes = sorted({m.mode for m in methods})
    gws = sorted({m.gateway for m in methods if m.gateway})
    gwd = sorted({m.gateway_domain for m in methods if m.mode == "GATEWAY" and m.gateway_domain})
    triggered = [f for f in flags if f.state == "TRIGGERED"]
    fired_web = [c for c in contribs if c.dimension == "website" and c.counted]
    if not methods:
        anon, susp = "Unknown", "Unknown"
    else:
        f1 = next((f for f in flags if f.flag_no == 1), None)
        anon = "Yes" if f1 and f1.state == "TRIGGERED" else ("No" if f1 and f1.state == "NOT_TRIGGERED" else "Unknown")
        susp = "Yes" if (ra and ra.payment_score is not None and ra.payment_score >= 50) else ("No" if ra and ra.payment_score is not None and not triggered else "Unknown")
    llm = db.query(LLMExtraction).filter_by(complaint_id=cm.id).order_by(LLMExtraction.id.desc()).first() if cm else None
    reviews = db.query(HumanReview).filter_by(case_id=case.id).order_by(HumanReview.id).all()
    return {
        "case_id": case.id, "capture_id": cap.id,
        "complaint_id": cm.complaint_ref if cm else None, "url": cap.original_url, "final_url": cap.final_url,
        "domain": dom.name, "registered_domain": dom.registered_domain,
        "domain_status": dom.status, "blacklist_status": dom.blacklist_status,
        "blacklist_source": {"source": dom.blacklist_source, "checked_at": _dt(dom.blacklist_checked_at)},
        "domain_age_days": age if age is not None else "NOT ASSESSED",
        "hosting_ip": {"ips": ips or "NOT ASSESSED", "asn": asn or "NOT ASSESSED", "provider": hosting.get("provider") or "NOT ASSESSED",
                       "cdn": hosting.get("cdn") or "NOT ASSESSED"},
        "website_type": [c.label for c in cls if c.kind == "website_type"] or ["Not determined"],
        "fraud_type": [{"label": c.label, "status": c.status, "signal_kinds": c.signal_kinds} for c in cls if c.kind == "fraud_type"],
        "payment_mode": modes or ["None observed"], "payment_gateway": gws or ["None observed"], "gateway_domain": gwd or ["None observed"],
        "anonymous_transfer": anon, "suspicious_payment": susp,
        "illegal_unauthorised_gateway_indicator": cap.analysis.get("gateway_indicator", "Requires Verification"),
        "gateway_indicator_reason": cap.analysis.get("gateway_indicator_reason", ""),
        "payment_red_flags": {"count": len(triggered), "list": [{"no": f.flag_no, "name": f.name, "reason": f.reason, "weight": f.weight,
                                                                "confidence": f.confidence, "human_state": f.human_state} for f in triggered]},
        "website_red_flags": {"count": len(fired_web),
                              "list": [{"id": c.indicator_id, "description": c.description, "reason": c.reason, "tier": c.tier,
                                        "effective_weight": c.effective_weight} for c in fired_web]},
        "applicable_criteria": ra.applicable_criteria if ra else None, "triggered_criteria": ra.triggered_flags if ra else None,
        "red_flag_percentage": ra.redflag_pct if ra else None,
        "red_flag_breakdown": ra.coverage.get("payment_flags") if ra else None,
        "payment_risk_score": ra.payment_score if ra and ra.payment_score is not None else "NOT ASSESSED",
        "overall_risk_level": ra.level if ra else "NOT ASSESSED",
        "investigation_priority": ra.priority if ra and ra.priority is not None else "NOT ASSESSED",
        "dimension_scores": {k: (v if v is not None else "NOT ASSESSED") for k, v in (ra.dimension_scores if ra else {}).items()},
        "floors_applied": ra.floors_applied if ra else [],
        "ai_confidence": {"mode": llm.mode if llm else "N/A", "model": llm.model if llm else "", "note": "Detector confidence is per indicator; "
                          "classification confidence is not calibrated in Stage 1 (shown as 'not calibrated')."},
        "classification_confidence": "not calibrated (Stage 1)",
        "evidence_available": "Yes" if ev_count else "No", "evidence_count": ev_count,
        "human_verification": case.human_verification, "case_status": case.status, "review_step": case.review_step,
        "reviewer_remarks": case.remarks, "action_recommended": case.action_recommended,
        "captured_at": _dt(cap.captured_at), "access_state": cap.access_state, "access_detail": cap.access_detail,
        "synthetic": cap.is_synthetic,
        "coverage": ra.coverage if ra else {},
        "reviews": [{"id": r.id, "target": r.target_type, "target_id": r.target_id, "action": r.action, "reason": r.reason_code,
                     "remarks": r.remarks, "actor_id": r.actor_id, "at": _dt(r.created_at)} for r in reviews],
        "notes": ["Investigation-priority score is not a probability of fraud or guilt.",
                  "A blacklist match is an intelligence indicator, not a fraud verdict.",
                  "Technical correlations are not proof of common ownership."],
    }
