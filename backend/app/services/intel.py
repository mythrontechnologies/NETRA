"""C3 domain intelligence: six domain states, five blacklist states, enrichment with provenance."""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..config import get_settings
from ..extraction.deterministic import registered_domain
from ..lab import sites as lab
from ..models import (BLACKLIST_STATES, BlacklistRecord, Complaint, BlacklistSource, ConnectorConfig, Domain,
                      DomainStatusHistory, Enrichment, Indicator, MonitoringConfig, utcnow)
from .audit import audit

RANK = {"Confirmed Blacklisted": 3, "Reported": 2, "Suspected": 1}


def get_or_create_domain(db: Session, host: str, synthetic: bool = False) -> Domain:
    host = host.lower().rstrip(".")
    d = db.query(Domain).filter_by(name=host).first()
    if d:
        return d
    d = Domain(name=host, registered_domain=registered_domain(host), is_synthetic=synthetic or host.endswith(".test"))
    db.add(d)
    db.flush()
    db.add(DomainStatusHistory(domain_id=d.id, field="status", old_value=None, new_value="New", reason="First observed"))
    db.add(DomainStatusHistory(domain_id=d.id, field="blacklist_status", old_value=None, new_value="Unknown", reason="First observed"))
    return d


def _set(db: Session, d: Domain, fieldname: str, new: str, reason: str, record: str = "", actor: str = "system"):
    old = getattr(d, fieldname)
    if old == new:
        return False
    setattr(d, fieldname, new)
    db.add(DomainStatusHistory(domain_id=d.id, field=fieldname, old_value=old, new_value=new, reason=reason[:500],
                               supporting_record=record[:300], actor=actor))
    return True


def lookup_blacklist(db: Session, d: Domain) -> tuple[str, str, datetime | None]:
    """Returns (state, source description, timestamp). 'Not Found' only if at least one enabled source was searched;
    'Unknown' if none could be searched (never an assumed clean)."""
    sources = db.query(BlacklistSource).filter_by(enabled=True).all()
    if not sources:
        return "Unknown", "No enabled blacklist source", None
    recs = db.query(BlacklistRecord).filter(BlacklistRecord.indicator_type == "DOMAIN",
                                            BlacklistRecord.value.in_([d.name, d.registered_domain])).all()
    if not recs:
        return "Not Found", "Searched: " + ", ".join(s.name for s in sources), utcnow()
    best = max(recs, key=lambda r: RANK[r.state])
    src = db.get(BlacklistSource, best.source_id)
    return best.state, f"{src.name} ({best.reference or 'no ref'})", best.recorded_at


def refresh_domain(db: Session, d: Domain, actor: str = "system") -> Domain:
    state, src, ts = lookup_blacklist(db, d)
    d.blacklist_source, d.blacklist_checked_at = src[:300], ts or utcnow()
    _set(db, d, "blacklist_status", state, f"Blacklist lookup: {src}", src, actor)
    # derived domain status (manual statuses Whitelisted/Previously Actioned are sticky until an officer changes them)
    if d.status in ("Whitelisted or Benign", "Previously Actioned") and state != "Confirmed Blacklisted":
        return d
    prior = db.query(func.count(func.distinct(Indicator.complaint_id))).join(Complaint, Complaint.id == Indicator.complaint_id).filter(
        Indicator.type.in_(["DOMAIN", "URL"]), Indicator.normalized_value.like(f"%{d.name}%"), Complaint.category != "Other").scalar() or 0
    monitored = db.query(MonitoringConfig).filter_by(domain_id=d.id, enabled=True).first() is not None
    if state == "Confirmed Blacklisted":
        new, why = "Blacklisted", "Confirmed blacklist record"
    elif monitored:
        new, why = "Under Monitoring", "Registered for periodic monitoring"
    elif state == "Reported" or prior >= 2:
        new, why = "Previously Reported", f"Reported in blacklist source or in {prior} complaint indicator(s)"
    else:
        new, why = "New", "No prior intelligence"
    _set(db, d, "status", new, why, src, actor)
    return d


def set_domain_status(db: Session, d: Domain, new: str, reason: str, actor: str):
    from ..models import DOMAIN_STATES
    if new not in DOMAIN_STATES:
        raise ValueError("Unknown domain state")
    if not reason.strip():
        raise ValueError("Reason required")
    _set(db, d, "status", new, reason, actor=actor)
    audit(db, actor, "DOMAIN_STATUS_SET", f"domain:{d.name}", {"status": new, "reason": reason})


def indicator_blacklist(db: Session, itype: str, value: str) -> tuple[str, str]:
    sources = db.query(BlacklistSource).filter_by(enabled=True).count()
    if not sources:
        return "Unknown", "No enabled source"
    recs = db.query(BlacklistRecord).filter_by(indicator_type=itype, value=value).all()
    if not recs:
        return "Not Found", "searched"
    best = max(recs, key=lambda r: RANK[r.state])
    return best.state, db.get(BlacklistSource, best.source_id).name


# ---------------------------------------------------------------- enrichment
def _row(db, d, kind, data, source, method, status="OK", freshness="live", capture_id=None, evidence_id=None):
    e = Enrichment(domain_id=d.id, kind=kind, data=data, source=source, method=method, connector_status=status,
                   freshness=freshness, capture_id=capture_id, evidence_id=evidence_id)
    db.add(e)
    return e


def enrich_domain(db: Session, d: Domain, capture_id: int | None = None, headers: dict | None = None,
                  public_lookups: bool | None = None) -> list[Enrichment]:
    """Collect domain/infrastructure intelligence. Lab domains use the clearly-labelled SYNTHETIC lab connector;
    other domains use public lookups only if enabled; otherwise the item is NOT ASSESSED (never guessed)."""
    out = []
    lab_data = lab.lab_dns(d.name) if d.name in get_settings().lab_hosts else None
    SRC = "NETRA-LAB connector (SYNTHETIC fixtures)"
    if lab_data:
        out += [
            _row(db, d, "dns", {"A": lab_data["A"], "AAAA": lab_data["AAAA"], "NS": lab_data["NS"], "MX": lab_data["MX"]}, SRC, "lab fixture", capture_id=capture_id),
            _row(db, d, "rdap", {"registrar": lab_data["registrar"], "created": lab_data["created"], "expires": lab_data["expires"],
                                 "status": ["active"], "registrant": "REDACTED (synthetic)"}, SRC, "lab fixture", capture_id=capture_id),
            _row(db, d, "tls", lab_data["tls"], SRC, "lab fixture", capture_id=capture_id),
            _row(db, d, "asn", {"asn": lab_data["asn"]}, SRC, "lab fixture", capture_id=capture_id),
            _row(db, d, "hosting", {"provider": lab_data["hosting"], "cdn": lab_data["cdn"]}, SRC, "lab fixture", capture_id=capture_id),
        ]
    else:
        pl = public_lookups if public_lookups is not None else get_settings().public_lookups_enabled
        server = (headers or {}).get("server", "") + " " + (headers or {}).get("via", "")
        cdn = "Cloudflare (header signature)" if ("cf-ray" in (headers or {}) or "cloudflare" in server.lower()) else None
        if pl:
            out += _public_lookups(db, d, capture_id)
        else:
            for k in ("dns", "rdap", "tls", "asn", "hosting"):
                out.append(_row(db, d, k, {"value": "NOT ASSESSED"}, "public-lookup connector", "disabled by configuration",
                                status="NOT ASSESSED", capture_id=capture_id))
        if cdn:
            out.append(_row(db, d, "hosting", {"cdn": cdn}, "HTTP response headers", "header signature", capture_id=capture_id))
    out.append(_row(db, d, "history", {"value": "NOT ASSESSED"}, "historical-infrastructure connector", "none configured",
                    status="NOT ASSESSED", freshness="n/a", capture_id=capture_id))
    return out


def _public_lookups(db, d, capture_id):
    rows = []
    try:
        import dns.resolver
        res = dns.resolver.Resolver()
        res.lifetime = 4
        data = {}
        for t in ("A", "AAAA", "NS", "MX"):
            try:
                data[t] = sorted(str(r) for r in res.resolve(d.name, t))
            except Exception:
                data[t] = []
        rows.append(_row(db, d, "dns", data, "system DNS resolver", "dnspython query", capture_id=capture_id))
    except Exception as e:
        rows.append(_row(db, d, "dns", {"error": str(e)[:200]}, "system DNS resolver", "dnspython query", "ERROR", capture_id=capture_id))
    try:
        import httpx
        r = httpx.get(f"https://rdap.org/domain/{d.name}", timeout=6, follow_redirects=True)
        j = r.json()
        ev = {e.get("eventAction"): e.get("eventDate") for e in j.get("events", [])}
        rows.append(_row(db, d, "rdap", {"registrar": next((e.get("vcardArray", [None, [[0, 0, 0, ""]]])[1][-1][3] for e in j.get("entities", []) if "registrar" in e.get("roles", [])), "UNKNOWN"),
                                         "created": ev.get("registration"), "expires": ev.get("expiration"), "status": j.get("status", [])},
                         "rdap.org", "RDAP HTTP", capture_id=capture_id))
    except Exception as e:
        rows.append(_row(db, d, "rdap", {"error": type(e).__name__}, "rdap.org", "RDAP HTTP", "NOT ASSESSED", capture_id=capture_id))
    try:
        from .ssrf import validate_url
        t = validate_url(f"https://{d.name}/")
        ctx = ssl.create_default_context()
        with socket.create_connection((t.ips[0], 443), timeout=5) as sock:  # pinned, validated address
            with ctx.wrap_socket(sock, server_hostname=d.name) as ss:
                c = ss.getpeercert()
        rows.append(_row(db, d, "tls", {"issuer": dict(x[0] for x in c["issuer"]).get("organizationName", ""), "not_before": c["notBefore"],
                                        "not_after": c["notAfter"], "serial": c["serialNumber"], "san": [v for _, v in c.get("subjectAltName", [])][:10]},
                         "TLS handshake", "ssl.getpeercert", capture_id=capture_id))
    except Exception as e:
        rows.append(_row(db, d, "tls", {"error": type(e).__name__}, "TLS handshake", "ssl.getpeercert", "NOT ASSESSED", capture_id=capture_id))
    rows.append(_row(db, d, "asn", {"value": "NOT ASSESSED"}, "Team Cymru DNS", "not implemented in Stage 1", "NOT ASSESSED", capture_id=capture_id))
    rows.append(_row(db, d, "hosting", {"value": "NOT ASSESSED"}, "ASN/hosting connector", "not implemented in Stage 1", "NOT ASSESSED", capture_id=capture_id))
    return rows


def domain_age_days(db: Session, d: Domain) -> int | None:
    e = db.query(Enrichment).filter_by(domain_id=d.id, kind="rdap").order_by(Enrichment.id.desc()).first()
    if not e or e.connector_status != "OK" or not e.data.get("created"):
        return None
    try:
        dt = datetime.fromisoformat(str(e.data["created"]).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (utcnow() - dt).days
    except Exception:
        return None


def seed_connectors(db: Session):
    rows = [
        ("Local blacklist (seeded)", "BLACKLIST", False, True, "", "Local seeded intelligence table (synthetic in demo)"),
        ("Public DNS/RDAP/TLS lookups", "PUBLIC", False, False, "", "Disabled by default: contacts third parties. Enable with NETRA_PUBLIC_LOOKUPS_ENABLED=true"),
        ("NETRA-LAB synthetic connector", "LAB", False, True, "", "Serves fictional DNS/RDAP/TLS for .test lab domains only"),
        ("CFCFRMS (I4C)", "INSTITUTIONAL", True, False, "", "Requires written authorisation record; DISABLED"),
        ("Bank / payment-aggregator requests", "INSTITUTIONAL", True, False, "", "Requires BNSS s.94 process and authorisation; DISABLED"),
        ("DoT Financial Fraud Risk Indicator", "INSTITUTIONAL", True, False, "", "Requires departmental access; DISABLED"),
        ("RBI authorised payment-aggregator list", "FEED", False, False, "", "Not connected in Stage 1; gateway indicator defaults to Requires Verification"),
        ("Certificate Transparency feed", "FEED", False, False, "", "Stage 2"),
    ]
    for n, k, inst, en, ref, desc in rows:
        if not db.query(ConnectorConfig).filter_by(name=n).first():
            db.add(ConnectorConfig(name=n, kind=k, institutional=inst, enabled=en, authorisation_ref=ref, description=desc,
                                   status="ENABLED" if en else "DISABLED"))
