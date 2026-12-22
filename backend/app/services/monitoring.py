"""C9-Lite periodic monitoring: scheduled safe re-fetch, snapshot comparison, significant-change alerts.
Read-only GETs through the pinned fetcher. Never submits forms, never logs in, never probes hidden endpoints."""
from __future__ import annotations

import json
from datetime import timedelta
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Domain, MonitoringAlert, MonitoringConfig, MonitoringSnapshot, utcnow
from . import evidence as ev
from . import htmlanalysis, intel, payments
from .audit import audit
from .ssrf import SSRFBlocked, safe_fetch, validate_url


class MonitoringError(ValueError):
    pass


def register(db: Session, host_or_url: str, interval_seconds: int, user_id: int | None, actor: str) -> MonitoringConfig:
    url = host_or_url if "://" in host_or_url else f"http://{host_or_url}/"
    s = get_settings()
    if interval_seconds < 1 or interval_seconds > 30 * 86400:
        raise MonitoringError("Interval must be between 1 second and 30 days")
    try:
        t = validate_url(url)
    except SSRFBlocked as e:
        raise MonitoringError(f"URL refused by SSRF policy: {e.reason}")
    if not t.lab and not s.monitoring_allow_public:
        raise MonitoringError("Stage 1 monitoring is limited to allow-listed synthetic lab sites "
                              "(set NETRA_MONITORING_ALLOW_PUBLIC=true after approval to monitor public URLs)")
    host = (urlsplit(url).hostname or "").lower()
    dom = intel.get_or_create_domain(db, host)
    cfg = db.query(MonitoringConfig).filter_by(domain_id=dom.id, url=url).first()
    if cfg:
        cfg.enabled, cfg.interval_seconds = True, interval_seconds
    else:
        cfg = MonitoringConfig(domain_id=dom.id, url=url, interval_seconds=interval_seconds, created_by=user_id,
                               is_synthetic=dom.is_synthetic)
        db.add(cfg)
    cfg.next_run_at = utcnow()
    db.flush()
    intel.refresh_domain(db, dom, actor)
    audit(db, actor, "MONITORING_REGISTERED", f"domain:{host}", {"interval_s": interval_seconds, "url": url})
    return cfg


def unregister(db: Session, cfg: MonitoringConfig, actor: str):
    cfg.enabled = False
    dom = db.get(Domain, cfg.domain_id)
    intel.refresh_domain(db, dom, actor)
    audit(db, actor, "MONITORING_STOPPED", f"domain:{dom.name}")


def _snapshot_data(db: Session, cfg: MonitoringConfig, dom: Domain) -> dict:
    fr = safe_fetch(cfg.url)
    html = fr.body.decode("utf-8", "replace") if fr.ok else ""
    analysis = htmlanalysis.analyze_html(html, fr.final_url or cfg.url) if html else {}
    state, detail = htmlanalysis.classify_access(fr.status, fr.headers, analysis.get("visible_text", ""), analysis, fr.error_code,
                                                 cfg.url, fr.final_url)
    det = payments.detect(analysis, html, dom.name, None) if analysis else []
    pay_ids = sorted({d.identifier for d in det if d.mode in ("UPI", "BANK_ACCOUNT", "CRYPTO") and d.identifier})
    enr = intel.enrich_domain(db, dom, None, fr.headers)
    dns = next((e.data for e in enr if e.kind == "dns" and e.connector_status == "OK"), {})
    tls = next((e.data for e in enr if e.kind == "tls" and e.connector_status == "OK"), {})
    for e in enr:  # snapshots keep their own copy; drop the per-call rows to avoid unbounded growth
        db.expunge(e)
    bl, _, _ = intel.lookup_blacklist(db, dom)
    return {"state": state, "status": fr.status, "dns": dns, "ips": dns.get("A", []) or ([fr.remote_ip] if fr.remote_ip else []), "tls": tls,
            "content_sha": htmlanalysis.sha(analysis.get("visible_text", "")) if analysis else "", "pay_ids": pay_ids, "bl": bl,
            "html": html, "text": analysis.get("visible_text", "")[:2000], "minhash": analysis.get("text_minhash", []),
            "error": fr.error, "detail": detail}


def take_snapshot(db: Session, cfg: MonitoringConfig, actor: str = "scheduler") -> tuple[MonitoringSnapshot, MonitoringAlert | None]:
    dom = db.get(Domain, cfg.domain_id)
    prev = db.query(MonitoringSnapshot).filter_by(config_id=cfg.id).order_by(MonitoringSnapshot.id.desc()).first()
    d = _snapshot_data(db, cfg, dom)
    art = ev.store(db, d["html"].encode(), kind="monitoring_snapshot_html", mime="text/html", actor=actor, domain_id=dom.id,
                   source_url=cfg.url, method="scheduled safe GET (read-only)", is_synthetic=dom.is_synthetic,
                   meta={"config_id": cfg.id, "availability": d["state"]})
    snap = MonitoringSnapshot(config_id=cfg.id, availability_state=d["state"], http_status=d["status"], dns=d["dns"], ips=d["ips"], tls=d["tls"],
                              content_sha256=d["content_sha"], payment_ids=d["pay_ids"], blacklist_status=d["bl"], evidence_id=art.id,
                              text_excerpt=d["text"])
    db.add(snap)
    db.flush()
    cfg.last_run_at = utcnow()
    cfg.next_run_at = utcnow() + timedelta(seconds=cfg.interval_seconds)
    alert = None
    if prev:
        changes = diff(prev, snap)
        if changes:
            sev = "HIGH" if any(c["severity"] == "HIGH" for c in changes) else "MEDIUM" if any(c["severity"] == "MEDIUM" for c in changes) else "LOW"
            alert = MonitoringAlert(config_id=cfg.id, before_snapshot_id=prev.id, after_snapshot_id=snap.id, changes=changes, severity=sev)
            db.add(alert)
            audit(db, actor, "MONITORING_ALERT", f"domain:{dom.name}", {"severity": sev, "changes": [c["field"] for c in changes]})
    ev.custody(db, art.id, "MONITORING_SNAPSHOT", actor, {"config_id": cfg.id, "sha256": art.sha256})
    db.flush()
    return snap, alert


def diff(a: MonitoringSnapshot, b: MonitoringSnapshot) -> list[dict]:
    ch = []

    def add(field, before, after, sev, note=""):
        ch.append({"field": field, "before": before, "after": after, "severity": sev, "note": note})

    if a.availability_state != b.availability_state:
        add("availability_state", a.availability_state, b.availability_state, "HIGH", "Availability/access state changed")
    if sorted(a.ips or []) != sorted(b.ips or []):
        add("ip_addresses", a.ips, b.ips, "HIGH", "IP change; technical observation only")
    for rec in ("NS", "MX"):
        if sorted((a.dns or {}).get(rec, [])) != sorted((b.dns or {}).get(rec, [])):
            add(f"dns_{rec.lower()}", (a.dns or {}).get(rec), (b.dns or {}).get(rec), "MEDIUM")
    ta, tb = a.tls or {}, b.tls or {}
    if (ta.get("serial"), ta.get("issuer")) != (tb.get("serial"), tb.get("issuer")):
        add("tls_certificate", {k: ta.get(k) for k in ("issuer", "serial", "not_after")}, {k: tb.get(k) for k in ("issuer", "serial", "not_after")}, "MEDIUM")
    if a.content_sha256 != b.content_sha256:
        add("content_hash", a.content_sha256[:16], b.content_sha256[:16], "MEDIUM", "Visible page content changed (before/after evidence stored)")
    if sorted(a.payment_ids or []) != sorted(b.payment_ids or []):
        add("payment_identifiers", a.payment_ids, b.payment_ids, "HIGH", "Beneficiary/payment identifier set changed (red flag 15 input)")
    if a.blacklist_status != b.blacklist_status:
        add("blacklist_status", a.blacklist_status, b.blacklist_status, "HIGH")
    return ch


def run_due(db: Session) -> int:
    now = utcnow()
    n = 0
    for cfg in db.query(MonitoringConfig).filter(MonitoringConfig.enabled.is_(True)).all():
        due = cfg.next_run_at
        if due is not None and due.tzinfo is None:
            due = due.replace(tzinfo=now.tzinfo)
        if due is None or due <= now:
            try:
                take_snapshot(db, cfg)
                n += 1
            except Exception as e:  # one failing target must not stop the loop
                audit(db, "scheduler", "MONITORING_ERROR", f"config:{cfg.id}", {"error": f"{type(e).__name__}: {e}"[:300]})
                cfg.next_run_at = now + timedelta(seconds=cfg.interval_seconds)
            db.commit()
    return n
