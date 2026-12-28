from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..db import get_db
from ..lab import sites as lab
from ..models import (BLACKLIST_STATES, DOMAIN_STATES, BlacklistRecord, BlacklistSource, Case, Complaint, CorrelationEdge, Domain,
                      DomainStatusHistory, Enrichment, Indicator, InfrastructureEntity, MonitoringAlert, MonitoringConfig, MonitoringSnapshot,
                      PaymentIdentifier, PaymentMethod, User, WebsiteCapture)
from ..security import require
from ..ser import row, rows
from ..services import intel, monitoring, reports
from ..services.audit import audit
from .pagination import paginate

router = APIRouter(prefix="/api", tags=["intel"])


@router.get("/dashboard")
def dashboard(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    c = lambda q: q.scalar() or 0  # noqa: E731
    from ..models import RiskAssessment
    latest = db.query(func.max(RiskAssessment.id)).group_by(RiskAssessment.capture_id).subquery()
    hi = db.query(RiskAssessment).filter(RiskAssessment.id.in_(db.query(latest)), RiskAssessment.level.in_(["High", "Critical"])).count()
    return {
        "complaints": c(db.query(func.count(Complaint.id))), "indicators": c(db.query(func.count(Indicator.id))),
        "new_domains": c(db.query(func.count(Domain.id)).filter_by(status="New")),
        "previously_reported_domains": c(db.query(func.count(Domain.id)).filter_by(status="Previously Reported")),
        "blacklisted_indicators": c(db.query(func.count(BlacklistRecord.id))) ,
        "blacklisted_domains": c(db.query(func.count(Domain.id)).filter(Domain.blacklist_status == "Confirmed Blacklisted")),
        "domains_under_monitoring": c(db.query(func.count(MonitoringConfig.id)).filter_by(enabled=True)),
        "websites_inspected": c(db.query(func.count(WebsiteCapture.id)).filter_by(purpose="INVESTIGATION")),
        "high_critical_priorities": hi,
        "payment_identifiers": c(db.query(func.count(PaymentIdentifier.id))),
        "pending_reviews": c(db.query(func.count(Case.id)).filter(Case.status != "Safe", Case.review_step.in_(["PENDING_REVIEW", "EVIDENCE_REVIEW", "PENDING_VERIFICATION", "NEEDS_FURTHER_EXAMINATION"]))),
        "recent_alerts": [{**row(a), "domain": db.get(Domain, db.get(MonitoringConfig, a.config_id).domain_id).name}
                          for a in db.query(MonitoringAlert).order_by(MonitoringAlert.id.desc()).limit(5)],
        "synthetic_only": not db.query(Complaint).filter_by(is_synthetic=False).count(),
    }


@router.get("/domains")
def domains(response: Response, q: str = "", status: str = "", blacklist: str = "", limit: int | None = None, offset: int | None = None,
            db: Session = Depends(get_db), _: User = Depends(require("read"))):
    qr = db.query(Domain)
    if q:
        qr = qr.filter(Domain.name.like(f"%{q}%"))
    if status:
        qr = qr.filter_by(status=status)
    if blacklist:
        qr = qr.filter_by(blacklist_status=blacklist)
    return {"states": DOMAIN_STATES, "blacklist_states": BLACKLIST_STATES, "items": rows(paginate(qr.order_by(Domain.id.desc()), response, limit=limit, offset=offset, size=300, max_size=300))}


@router.get("/domains/{did}")
def domain(did: int, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    d = db.get(Domain, did)
    if not d:
        raise HTTPException(404, "Not found")
    edges = []
    for e in db.query(CorrelationEdge).filter_by(domain_id=did):
        ent = db.get(InfrastructureEntity, e.entity_id)
        others = sorted({db.get(Domain, x.domain_id).name for x in db.query(CorrelationEdge).filter(CorrelationEdge.entity_id == ent.id, CorrelationEdge.domain_id != did)})
        edges.append({"relation": e.relation, "kind": ent.kind, "value": ent.value, "shared_with": others, "note": e.note})
    lastcap = {}
    for e in db.query(Enrichment).filter_by(domain_id=did).order_by(Enrichment.id):
        lastcap[e.kind] = e  # latest per kind
    return {"domain": row(d), "history": rows(db.query(DomainStatusHistory).filter_by(domain_id=did).order_by(DomainStatusHistory.id.desc())),
            "enrichment": [row(e) for e in lastcap.values()], "correlation": edges,
            "captures": [{"id": c.id, "url": c.original_url, "access_state": c.access_state, "captured_at": c.captured_at.isoformat()}
                         for c in db.query(WebsiteCapture).filter_by(domain_id=did).order_by(WebsiteCapture.id.desc())],
            "monitoring": rows(db.query(MonitoringConfig).filter_by(domain_id=did)), "age_days": intel.domain_age_days(db, d)}


class StatusIn(BaseModel):
    status: str
    reason: str = Field(min_length=3, max_length=500)


@router.post("/domains/{did}/status")
def set_status(did: int, b: StatusIn, db: Session = Depends(get_db), user: User = Depends(require("set_domain_status"))):
    d = db.get(Domain, did)
    if not d:
        raise HTTPException(404, "Not found")
    try:
        intel.set_domain_status(db, d, b.status, b.reason, user.username)
    except ValueError as e:
        raise HTTPException(422, str(e))
    db.commit()
    return row(d)


@router.get("/blacklist")
def blacklist(q: str = "", db: Session = Depends(get_db), _: User = Depends(require("read"))):
    qr = db.query(BlacklistRecord)
    if q:
        qr = qr.filter(BlacklistRecord.value.like(f"%{q}%"))
    srcs = {s.id: s for s in db.query(BlacklistSource)}
    result = None
    if q:
        d = db.query(Domain).filter_by(name=q.lower()).first()
        if d:
            st, src, ts = intel.lookup_blacklist(db, d)
            result = {"state": st, "source": src, "checked_at": ts.isoformat() if ts else None}
        else:
            st, src = intel.indicator_blacklist(db, "UPI" if "@" in q else "DOMAIN", q.lower())
            result = {"state": st, "source": src}
    return {"states": BLACKLIST_STATES, "lookup": result, "sources": rows(srcs.values()),
            "records": [{**row(r), "source": srcs[r.source_id].name} for r in qr.order_by(BlacklistRecord.id.desc()).limit(300)]}


class BLIn(BaseModel):
    indicator_type: str = Field(pattern="^(DOMAIN|UPI|PHONE|EMAIL)$")
    value: str = Field(min_length=3, max_length=300)
    state: str = Field(pattern="^(Confirmed Blacklisted|Reported|Suspected)$")
    reference: str = Field("", max_length=300)


@router.post("/blacklist")
def add_blacklist(b: BLIn, db: Session = Depends(get_db), user: User = Depends(require("admin_blacklist"))):
    src = db.query(BlacklistSource).filter_by(enabled=True).first()
    if not src:
        raise HTTPException(409, "No enabled blacklist source")
    r = BlacklistRecord(source_id=src.id, indicator_type=b.indicator_type, value=b.value.lower(), state=b.state, reference=b.reference, is_synthetic=src.is_synthetic)
    db.add(r)
    audit(db, user.username, "BLACKLIST_RECORD_ADDED", f"{b.indicator_type}:{b.value}", {"state": b.state})
    db.commit()
    return row(r)


@router.get("/payments")
def payments(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    out = []
    for p in db.query(PaymentIdentifier).order_by(PaymentIdentifier.id.desc()).limit(300):
        caps = {m.capture_id for m in db.query(PaymentMethod).filter_by(identifier_id=p.id)}
        compl = db.query(func.count(func.distinct(Indicator.complaint_id))).filter(Indicator.type == "UPI", Indicator.normalized_value == p.canonical).scalar() or 0
        bl = intel.indicator_blacklist(db, "UPI", p.canonical) if p.type == "UPI" else ("Unknown", "")
        out.append({**row(p), "captures": sorted(caps), "complaints": compl, "blacklist_status": bl[0], "blacklist_source": bl[1],
                    "priority_floor_70": compl >= 3})
    return out


@router.get("/infrastructure")
def infrastructure(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    out = []
    for e in db.query(InfrastructureEntity).order_by(InfrastructureEntity.id):
        ds = sorted({db.get(Domain, x.domain_id).name for x in db.query(CorrelationEdge).filter_by(entity_id=e.id)})
        out.append({"kind": e.kind, "value": e.value, "domains": ds, "shared": len(ds) > 1,
                    "note": "Technical link only; shared infrastructure is not proof of common ownership."})
    return sorted(out, key=lambda x: (-len(x["domains"]), x["kind"]))


# ------------------------------------------------------------- monitoring
class MonIn(BaseModel):
    url: str = Field(min_length=3, max_length=2000)
    interval_seconds: int = Field(3600, ge=1, le=30 * 86400)


@router.post("/monitoring")
def mon_register(b: MonIn, db: Session = Depends(get_db), user: User = Depends(require("monitor_register"))):
    try:
        cfg = monitoring.register(db, b.url, b.interval_seconds, user.id, user.username)
    except monitoring.MonitoringError as e:
        db.rollback()
        raise HTTPException(422, str(e))
    db.commit()
    return row(cfg)


@router.get("/monitoring")
def mon_list(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    out = []
    for c in db.query(MonitoringConfig).order_by(MonitoringConfig.id.desc()):
        last = db.query(MonitoringSnapshot).filter_by(config_id=c.id).order_by(MonitoringSnapshot.id.desc()).first()
        out.append({**row(c), "domain": db.get(Domain, c.domain_id).name, "snapshots": db.query(MonitoringSnapshot).filter_by(config_id=c.id).count(),
                    "last_state": last.availability_state if last else None, "alerts": db.query(MonitoringAlert).filter_by(config_id=c.id).count(),
                    "lab_variant": lab.variant(db.get(Domain, c.domain_id).name) if db.get(Domain, c.domain_id).name in lab.LAB_META else None})
    return out


@router.post("/monitoring/{cid}/run")
def mon_run(cid: int, db: Session = Depends(get_db), user: User = Depends(require("monitor_register"))):
    c = db.get(MonitoringConfig, cid)
    if not c:
        raise HTTPException(404, "Not found")
    snap, alert = monitoring.take_snapshot(db, c, user.username)
    db.commit()
    return {"snapshot": row(snap, exclude=("text_excerpt",)), "alert": row(alert) if alert else None}


@router.post("/monitoring/{cid}/stop")
def mon_stop(cid: int, db: Session = Depends(get_db), user: User = Depends(require("monitor_register"))):
    c = db.get(MonitoringConfig, cid)
    if not c:
        raise HTTPException(404, "Not found")
    monitoring.unregister(db, c, user.username)
    db.commit()
    return row(c)


@router.get("/monitoring/{cid}/snapshots")
def mon_snaps(cid: int, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    return rows(db.query(MonitoringSnapshot).filter_by(config_id=cid).order_by(MonitoringSnapshot.id.desc()).limit(100))


@router.get("/monitoring-alerts")
def mon_alerts(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    out = []
    for a in db.query(MonitoringAlert).order_by(MonitoringAlert.id.desc()).limit(200):
        cfg = db.get(MonitoringConfig, a.config_id)
        out.append({**row(a), "domain": db.get(Domain, cfg.domain_id).name,
                    "before_evidence_id": db.get(MonitoringSnapshot, a.before_snapshot_id).evidence_id, "after_evidence_id": db.get(MonitoringSnapshot, a.after_snapshot_id).evidence_id})
    return out


@router.post("/monitoring-alerts/{aid}/ack")
def ack(aid: int, db: Session = Depends(get_db), user: User = Depends(require("review"))):
    a = db.get(MonitoringAlert, aid)
    if not a:
        raise HTTPException(404, "Not found")
    a.acknowledged = True
    audit(db, user.username, "ALERT_ACK", f"alert:{aid}")
    db.commit()
    return row(a)


@router.get("/monitoring-export.{fmt}")
def mon_export(fmt: str, config_id: int | None = None, db: Session = Depends(get_db), user: User = Depends(require("report"))):
    if fmt not in ("csv", "xlsx"):
        raise HTTPException(404, "csv or xlsx")
    data, mime, name = reports.monitoring_export(db, fmt, config_id)
    audit(db, user.username, "MONITORING_EXPORT", "", {"format": fmt}, commit=True)
    return Response(data, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{name}"'})


class VariantIn(BaseModel):
    host: str
    variant: int = Field(ge=1, le=2)


@router.post("/lab/variant")
def lab_variant(b: VariantIn, db: Session = Depends(get_db), user: User = Depends(require("lab_control"))):
    try:
        lab.set_variant(b.host, b.variant)
    except KeyError:
        raise HTTPException(404, "Not a lab host")
    audit(db, user.username, "LAB_VARIANT_CHANGED", b.host, {"variant": b.variant, "note": "SYNTHETIC lab page changed to demonstrate monitoring"}, commit=True)
    return {"host": b.host, "variant": b.variant}


@router.get("/lab/sites")
def lab_sites(_: User = Depends(require("read"))):
    return [{"host": h, "variant": lab.variant(h), "synthetic": True} for h in lab.LAB_META]
