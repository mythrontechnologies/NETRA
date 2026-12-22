"""Append-only, hash-chained audit log."""
import hashlib
import json

from sqlalchemy.orm import Session

from ..models import AuditEvent, utcnow

GENESIS = "0" * 64


def _h(prev: str, actor: str, action: str, target: str, detail: dict, ts: str) -> str:
    payload = json.dumps([prev, actor, action, target, detail, ts], sort_keys=True, default=str)
    return hashlib.sha256(payload.encode()).hexdigest()


def audit(db: Session, actor: str, action: str, target: str = "", detail: dict | None = None, commit: bool = False):
    detail = detail or {}
    last = db.query(AuditEvent).order_by(AuditEvent.id.desc()).first()
    prev = last.event_hash if last else GENESIS
    ts = utcnow()
    ev = AuditEvent(actor=actor, action=action, target=target, detail=detail, prev_hash=prev,
                    event_hash=_h(prev, actor, action, target, detail, ts.isoformat()), created_at=ts)
    db.add(ev)
    db.flush()
    if commit:
        db.commit()
    return ev


def verify_audit_chain(db: Session) -> dict:
    prev = GENESIS
    n = 0
    for ev in db.query(AuditEvent).order_by(AuditEvent.id).all():
        ts = ev.created_at
        if ev.prev_hash != prev:
            return {"ok": False, "broken_at": ev.id, "checked": n}
        # recompute; SQLite drops tzinfo, so compare on both representations
        cands = {_h(prev, ev.actor, ev.action, ev.target, ev.detail, ts.isoformat()),
                 _h(prev, ev.actor, ev.action, ev.target, ev.detail, ts.replace(tzinfo=__import__("datetime").timezone.utc).isoformat())}
        if ev.event_hash not in cands:
            return {"ok": False, "broken_at": ev.id, "checked": n}
        prev = ev.event_hash
        n += 1
    return {"ok": True, "checked": n}
