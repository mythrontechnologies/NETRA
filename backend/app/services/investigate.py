"""Orchestrates one website investigation: inspect → evidence → analysis → payments → intelligence → risk → case."""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import (Case, Complaint, CorrelationEdge, Domain, Enrichment, EvidenceArtefact, Indicator, InfrastructureEntity,
                      LLMExtraction, PaymentIdentifier, PaymentMethod, PaymentRedFlag, RiskAssessment, RiskContribution,
                      WebsiteCapture, WebsiteClassification, WebsiteFinding, WeightConfig, utcnow)
from . import evidence as ev
from . import htmlanalysis, indicators, intel, payments, risk
from .audit import audit
from .brands import check_domain
from .classify import classify
from .inspector import InspectResult, inspect_url


def _weights(db: Session) -> tuple[dict, dict]:
    fw, alpha = {}, {}
    for w in db.query(WeightConfig).all():
        if w.key.startswith("flag."):
            fw[int(w.key.split(".")[1])] = w.value
        elif w.key.startswith("alpha."):
            alpha[w.key.split(".")[1]] = w.value
    return fw, alpha


def _entity(db, kind, value) -> InfrastructureEntity:
    e = db.query(InfrastructureEntity).filter_by(kind=kind, value=value).first()
    if not e:
        e = InfrastructureEntity(kind=kind, value=value)
        db.add(e)
        db.flush()
    return e


def _edge(db, dom, ent, rel, cap):
    if not db.query(CorrelationEdge).filter_by(domain_id=dom.id, entity_id=ent.id, relation=rel).first():
        db.add(CorrelationEdge(domain_id=dom.id, entity_id=ent.id, relation=rel, capture_id=cap.id))


def investigate(db: Session, url: str, *, complaint: Complaint | None = None, actor: str = "system",
                user_id: int | None = None, resolver=None, result: InspectResult | None = None,
                purpose: str = "INVESTIGATION") -> WebsiteCapture:
    r = result or inspect_url(url, resolver)
    host = (urlsplit(r.final_url or url).hostname or urlsplit(url).hostname or "").lower()
    orig_host = (urlsplit(url).hostname or host).lower()
    synthetic = orig_host.endswith(".test") or bool(complaint and complaint.is_synthetic)
    if complaint and synthetic != complaint.is_synthetic:  # never mix synthetic and real provenance
        raise ValueError("Synthetic/real provenance mismatch between complaint and target; refused")
    dom = intel.get_or_create_domain(db, orig_host, synthetic)
    intel.refresh_domain(db, dom, actor)
    cap = WebsiteCapture(complaint_id=complaint.id if complaint else None, domain_id=dom.id, original_url=url[:2000],
                         final_url=r.final_url[:2000], http_status=r.http_status, access_state=r.access_state,
                         access_detail=r.access_detail[:500], redirect_chain=r.chain, title=r.analysis.get("title", "")[:500],
                         visible_text=r.analysis.get("visible_text", "")[:100000], forms=r.analysis.get("forms", []),
                         contacts=r.analysis.get("contacts", {}), claims=r.analysis.get("claims", []),
                         network=r.network, environment=r.environment, is_synthetic=dom.is_synthetic, purpose=purpose)
    db.add(cap)
    db.flush()
    who = actor
    E: dict[str, int] = {}

    def keep(kind, data, mime, **kw):
        a = ev.store(db, data, kind=kind, mime=mime, actor=who, capture_id=cap.id, domain_id=dom.id,
                     source_url=r.final_url or url, is_synthetic=dom.is_synthetic, **kw)
        return a

    raw = keep("html_raw", (r.raw_html or "").encode(), "text/html", method="HTTP GET (pinned, validated)") if r.raw_html else None
    if raw:
        E["html"] = raw.id
        cap.html_evidence_id = raw.id
    if r.dom_html:
        d = keep("dom_rendered", r.dom_html.encode(), "text/html", method="Chromium page.content()", parent_id=raw.id if raw else None)
        E.setdefault("html", d.id)
        cap.html_evidence_id = cap.html_evidence_id or d.id
    if r.screenshot:
        s = keep("screenshot", r.screenshot, "image/png", method="Chromium page.screenshot()", parent_id=raw.id if raw else None)
        cap.screenshot_evidence_id = s.id
        E["screenshot"] = s.id
    keep("redirect_chain", json.dumps(r.chain, indent=1).encode(), "application/json", method="validated redirect resolution")
    keep("network_metadata", json.dumps(r.network, indent=1, default=str).encode(), "application/json", method="Chromium route log",
         meta={"environment": r.environment})
    if r.download:
        keep("download_quarantine", r.download["body"], "application/octet-stream", method="quarantine (hash only; never executed)",
             meta={k: v for k, v in r.download.items() if k != "body"})
        cap.analysis = {"download": {k: v for k, v in r.download.items() if k != "body"}}
    for u, b in list(r.resources.items())[:15]:
        keep("subresource", b, "application/octet-stream", method="sub-resource fetched during render", parent_id=raw.id if raw else None,
             meta={"url": u})
    # enrichment
    enr = intel.enrich_domain(db, dom, cap.id, r.headers)
    e_art = keep("enrichment_bundle", json.dumps([{"kind": e.kind, "data": e.data, "source": e.source, "method": e.method,
                                                    "status": e.connector_status} for e in enr], indent=1).encode(), "application/json",
                 method="enrichment connectors")
    E["enrichment"] = e_art.id
    for e in enr:
        e.evidence_id = e_art.id
    db.flush()
    # analysis & findings
    a = dict(r.analysis or {})
    if r.analysis.get("screenshot_dhash") is None and r.screenshot:
        try:
            a["screenshot_dhash"] = htmlanalysis.dhash(r.screenshot)
        except Exception:
            pass
    cap.analysis = {**a, **cap.analysis}
    fnd = lambda code, desc, cls, detail=None, human="PENDING": db.add(WebsiteFinding(  # noqa: E731
        capture_id=cap.id, code=code, description=desc, observation_class=cls, evidence_id=E.get("html"), detail=detail or {}))
    for f in a.get("forms", []):
        fnd("FORM", f"Form → {f['action']} ({f['method']}); fields: " + ", ".join(x["name"] or x["type"] for x in f["fields"]), "DIRECT", f)
        if f["has_password"]:
            fnd("LOGIN_INTERFACE", "Login/credential interface present", "DIRECT", {"action": f["action"]})
        if f["has_card_fields"]:
            fnd("PAYMENT_INTERFACE", "Card-entry interface present (values never stored)", "DIRECT", {"action": f["action"]})
    for c in a.get("claims", []):
        fnd("CLAIM:" + c["claim"], f"Visible claim: “{c['text']}”", "DIRECT")
    for o in a.get("static_code_observations", []):
        fnd(o["code"], f"{o['match']} — {o['note']}", "STATIC_CODE", o)
    for s_ in a.get("scripts", []):
        if s_.get("inline_sha256") or s_.get("src_sha256"):
            fnd("SCRIPT_HASH", f"Script {s_.get('src') or '(inline)'} sha256={(s_.get('inline_sha256') or s_.get('src_sha256'))[:16]}…", "STATIC_CODE", s_)
    for t in a.get("trackers", []):
        fnd("TRACKER", f"{t['kind']}: {t['value']}", "STATIC_CODE", t)
    if a.get("uses_obfuscation_markers"):
        fnd("OBFUSCATION_MARKERS", "Obfuscation markers in script (eval/atob/fromCharCode)", "STATIC_CODE")
    if r.download:
        fnd("DOWNLOAD_OFFERED", f"Download offered: {r.download['content_type']} ({r.download['size']} bytes) — quarantined, hash only", "DIRECT", {k: v for k, v in r.download.items() if k != "body"})
    for ip in {x for e in enr if e.kind == "dns" for x in e.data.get("A", [])}:
        _edge(db, dom, _entity(db, "ip", ip), "resolves_to", cap)
    for e in enr:
        if e.kind == "dns":
            for ns in e.data.get("NS", []):
                _edge(db, dom, _entity(db, "nameserver", ns), "uses_nameserver", cap)
        if e.kind == "rdap" and e.data.get("registrar"):
            _edge(db, dom, _entity(db, "registrar", e.data["registrar"]), "registered_with", cap)
        if e.kind == "tls" and e.data.get("serial"):
            _edge(db, dom, _entity(db, "tls_cert", f"{e.data.get('issuer','')}#{e.data['serial']}"), "presents_certificate", cap)
        if e.kind == "asn" and e.data.get("asn"):
            _edge(db, dom, _entity(db, "asn", e.data["asn"]), "announced_by", cap)
    if a.get("favicon_sha256"):
        _edge(db, dom, _entity(db, "favicon_hash", a["favicon_sha256"]), "uses_favicon", cap)
    for t in a.get("trackers", []):
        _edge(db, dom, _entity(db, "tracker_id", t["value"]), "embeds_tracker", cap)
    # payments
    qr = r.qr_candidates
    det = payments.detect(a, r.dom_html or r.raw_html or "", dom.name, qr) if a else []
    for d in det:
        pid = None
        if d.identifier and d.mode in ("UPI", "BANK_ACCOUNT", "CRYPTO"):
            ident = d.identifier.lower() if d.mode == "UPI" else d.identifier
            pid = db.query(PaymentIdentifier).filter_by(type=d.mode, canonical=ident).first()
            if not pid:
                pid = PaymentIdentifier(type=d.mode, canonical=ident, is_synthetic=dom.is_synthetic)
                db.add(pid)
                db.flush()
        db.add(PaymentMethod(capture_id=cap.id, mode=d.mode, identifier_id=pid.id if pid else None, identifier=d.identifier[:300],
                             gateway=d.gateway, gateway_domain=d.gateway_domain, beneficiary=d.beneficiary[:200],
                             detection_method=d.method, confidence=d.confidence, in_image=d.in_image, evidence_id=E.get("html")))
    fw, alpha = _weights(db)
    prior_sets = []
    for pc in db.query(WebsiteCapture).filter(WebsiteCapture.domain_id == dom.id, WebsiteCapture.id != cap.id).all():
        ids = {m.identifier for m in db.query(PaymentMethod).filter_by(capture_id=pc.id) if m.mode in ("UPI", "BANK_ACCOUNT", "CRYPTO") and m.identifier}
        if ids:
            prior_sets.append(ids)
    bl_domains = {x.value for x in db.query(intel.BlacklistRecord).filter_by(indicator_type="DOMAIN")}
    flags = payments.evaluate_flags(det, a, dom.name, cap.title, fw, prior_sets[-1:] if prior_sets else None, bl_domains) if a else \
        [{"flag_no": n, "name": nm, "weight": w, "state": "NOT_ASSESSED", "reason": f"Page not assessed ({r.access_state})", "confidence": 0.0} for n, nm, w in payments.FLAGS]
    for f in flags:
        db.add(PaymentRedFlag(capture_id=cap.id, flag_no=f["flag_no"], name=f["name"], weight=f["weight"], state=f["state"],
                              confidence=f["confidence"], reason=f["reason"], evidence_id=E.get("html")))
    ind_gw, ind_gw_why = payments.gateway_indicator(det)
    cap.analysis = {**cap.analysis, "gateway_indicator": ind_gw, "gateway_indicator_reason": ind_gw_why}
    # classification
    cplx = db.get(Complaint, cap.complaint_id) if cap.complaint_id else None
    llm_cats = []
    if cplx:
        x = db.query(LLMExtraction).filter_by(complaint_id=cplx.id).order_by(LLMExtraction.id.desc()).first()
        llm_cats = x.suggested_categories if x else []
    labels = classify(dom.name, a, {d.mode for d in det}, [cplx.category] if cplx and cplx.category else [], llm_cats,
                      (cplx.narrative if cplx else "")) if a else []
    for lb in labels:
        db.add(WebsiteClassification(capture_id=cap.id, kind=lb["kind"], label=lb["label"], family=lb["family"], signal_kinds=lb["signal_kinds"],
                                     signals=lb["signals"], status=lb["status"], classification_confidence=None))
    # intelligence context
    # only complaints that allege a loss/fraud count as "reported"; service queries ("Other") about a domain are not reports
    complaint_count = db.query(func.count(func.distinct(Indicator.complaint_id))).join(Complaint, Complaint.id == Indicator.complaint_id).filter(
        Indicator.type.in_(["DOMAIN", "URL"]), Indicator.normalized_value.like(f"%{dom.name}%"),
        Complaint.category != "Other").scalar() or 0
    rep = 0
    for d in det:
        if d.mode in ("UPI", "BANK_ACCOUNT", "CRYPTO") and d.identifier:
            n = db.query(func.count(func.distinct(Indicator.complaint_id))).filter(
                Indicator.type == "UPI", Indicator.normalized_value == d.identifier.lower()).scalar() or 0
            n2 = db.query(func.count(func.distinct(PaymentMethod.capture_id))).filter(PaymentMethod.identifier == d.identifier).scalar() or 0
            rep = max(rep, n, n2)
    similar, shared = [], []
    for oc in db.query(WebsiteCapture).filter(WebsiteCapture.id != cap.id, WebsiteCapture.domain_id != dom.id, WebsiteCapture.purpose == "INVESTIGATION").all():
        if not oc.analysis.get("dom_ngrams") or not a:
            continue
        sim = {x["code"]: x["value"] for x in htmlanalysis.compare(a, oc.analysis)}
        if sim.get("TEXT_SIMILARITY", 0) >= 0.5 or sim.get("DOM_STRUCTURE_SIMILARITY", 0) >= 0.7:
            ra = db.query(RiskAssessment).filter_by(capture_id=oc.id).order_by(RiskAssessment.id.desc()).first()
            odom = db.get(Domain, oc.domain_id)
            if ra and ra.level in ("High", "Critical") or odom.blacklist_status in ("Confirmed Blacklisted", "Reported"):
                similar.append({"other_domain": odom.name, "text": sim.get("TEXT_SIMILARITY", 0), "dom": sim.get("DOM_STRUCTURE_SIMILARITY", 0)})
    my_ents = {e.entity_id for e in db.query(CorrelationEdge).filter_by(domain_id=dom.id) if db.get(InfrastructureEntity, e.entity_id).kind in ("ip", "nameserver")}
    for other in db.query(Domain).filter(Domain.id != dom.id).all():
        oe = {e.entity_id for e in db.query(CorrelationEdge).filter_by(domain_id=other.id)}
        if my_ents & oe and other.blacklist_status in ("Confirmed Blacklisted", "Reported"):
            shared.append(other.name)
    hosting = next(({"provider": e.data.get("provider"), "cdn": e.data.get("cdn")} for e in enr if e.kind == "hosting" and e.connector_status == "OK" and e.data.get("provider")), None)
    tls = next((e.data for e in enr if e.kind == "tls" and e.connector_status == "OK"), None)
    inds = indicators.build(host=dom.name, access_state=cap.access_state, analysis=a, flags=flags, age_days=intel.domain_age_days(db, dom),
                            hosting=hosting, tls=tls, blacklist_state=dom.blacklist_status, blacklist_src=dom.blacklist_source,
                            complaint_count=complaint_count, payment_repeat=rep, similar=similar, shared_with_flagged=shared,
                            evidence_ids=E, has_complaint=bool(cplx))
    bankgov = [b for b in check_domain(dom.name) if b["kind"] in ("bank", "gov")]
    fctx = {"impersonates_bank_or_gov": bool(bankgov), "payment_id_complaint_count": rep,
            "credential_or_payment_form": any(f["has_password"] or f["has_card_fields"] for f in a.get("forms", [])) or bool(det),
            "digital_arrest_or_legal_threat": any(c["claim"] == "digital_arrest" for c in a.get("claims", []))}
    res = risk.compute(inds, alpha, fctx)
    ps = payments.payment_score(flags)
    pstats = payments.red_flag_stats(flags)
    crit = [i for i in inds if i.dimension in ("payment", "website") and i.tier != risk.CONTEXTUAL]
    wcrit = [i for i in crit if i.dimension == "website"]
    def _st(items):
        t = sum(1 for i in items if i.state == risk.FIRED)
        ap = sum(1 for i in items if i.state in (risk.FIRED, risk.NOT_FIRED))
        return {"triggered": t, "applicable": ap, "percentage": round(t / ap * 100, 1) if ap else None}
    stats = _st(crit)  # unweighted: triggered applicable criteria / applicable criteria; N/A and NOT ASSESSED excluded
    ra = RiskAssessment(capture_id=cap.id, dimension_scores=res.dimension_scores, priority=res.priority, level=res.level,
                        floors_applied=res.floors_applied, payment_score=ps, triggered_flags=stats["triggered"],
                        applicable_criteria=stats["applicable"], redflag_pct=stats["percentage"],
                        coverage={**res.coverage, "access_state": cap.access_state, "inconclusive": res.inconclusive, "payment_flags": pstats, "website_checks": _st(wcrit),
                                  "base_priority": res.base_priority, "similar": similar, "shared_infra": shared})
    db.add(ra)
    db.flush()
    for c in res.contributions:
        db.add(RiskContribution(assessment_id=ra.id, indicator_id=c.indicator_id, dimension=c.dimension, description=c.description,
                                evidence_id=c.evidence_id, evidence_family=c.family, tier=c.tier, original_weight=c.original_weight,
                                effective_weight=c.effective_weight, detector_confidence=c.detector_confidence,
                                corroboration_ref=c.corroboration_ref, contribution=c.contribution, counted=c.counted, reason=c.reason))
    action = ("Verify" if res.inconclusive or res.dimension_scores.get("website") is None or ra.level in ("NOT ASSESSED", "INCONCLUSIVE") else
              {"Low": "Monitor", "Medium": "Monitor", "High": "Verify", "Critical": "Notice"}.get(ra.level, "Verify"))
    case = Case(capture_id=cap.id, complaint_id=cap.complaint_id, status="Needs Attention", action_recommended=action,
                is_synthetic=dom.is_synthetic)
    db.add(case)
    ev.build_manifest(db, cap, actor)
    audit(db, actor, "WEBSITE_INSPECTED", f"capture:{cap.id}", {"url": url, "access_state": cap.access_state, "priority": ra.priority,
                                                               "level": ra.level, "synthetic": dom.is_synthetic})
    db.flush()
    return cap
