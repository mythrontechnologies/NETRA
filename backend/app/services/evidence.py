"""C8 Evidence Custodian: content-addressed storage, manifests, hash-chained custody log."""
from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path

from sqlalchemy import event
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import (AuditEvent, CustodyEvent, EvidenceArtefact, EvidenceManifest, WebsiteCapture, utcnow)

GENESIS = "0" * 64


# ---- append-only guard (application layer; migrations add DB triggers too) ----
@event.listens_for(CustodyEvent, "before_update")
@event.listens_for(CustodyEvent, "before_delete")
@event.listens_for(AuditEvent, "before_update")
@event.listens_for(AuditEvent, "before_delete")
def _append_only(mapper, connection, target):
    raise PermissionError(f"{mapper.class_.__name__} is append-only")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _path(sha: str) -> Path:
    root = Path(get_settings().evidence_dir)
    p = root / sha[:2] / sha
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def _chain_hash(prev, evidence_id, action, actor, detail, ts) -> str:
    return hashlib.sha256(json.dumps([prev, evidence_id, action, actor, detail, ts], sort_keys=True,
                                     default=str).encode()).hexdigest()


def custody(db: Session, evidence_id: int | None, action: str, actor: str, detail: dict | None = None):
    detail = detail or {}
    last = db.query(CustodyEvent).order_by(CustodyEvent.id.desc()).first()
    prev = last.event_hash if last else GENESIS
    ts = utcnow()
    ev = CustodyEvent(evidence_id=evidence_id, action=action, actor=actor, detail=detail, prev_hash=prev,
                      event_hash=_chain_hash(prev, evidence_id, action, actor, detail, ts.isoformat()),
                      created_at=ts)
    db.add(ev)
    db.flush()
    return ev


def store(db: Session, data: bytes, *, kind: str, mime: str, actor: str = "system", capture_id: int | None = None,
          domain_id: int | None = None, source_url: str = "", method: str = "", parent_id: int | None = None,
          meta: dict | None = None, is_synthetic: bool = False) -> EvidenceArtefact:
    sha = sha256_bytes(data)
    p = _path(sha)
    if not p.exists():
        p.write_bytes(data)
        p.chmod(0o440)
    art = EvidenceArtefact(sha256=sha, size=len(data), mime=mime, kind=kind, parent_id=parent_id,
                           capture_id=capture_id, domain_id=domain_id, source_url=source_url, method=method,
                           meta=meta or {}, is_synthetic=is_synthetic)
    db.add(art)
    db.flush()
    custody(db, art.id, "CAPTURED", actor, {"sha256": sha, "kind": kind, "size": len(data), "method": method})
    return art


def read(art: EvidenceArtefact) -> bytes:
    return _path(art.sha256).read_bytes()


def verify_artefact(art: EvidenceArtefact) -> dict:
    p = _path(art.sha256)
    if not p.exists():
        return {"id": art.id, "ok": False, "reason": "FILE_MISSING", "expected": art.sha256}
    actual = sha256_bytes(p.read_bytes())
    return {"id": art.id, "ok": actual == art.sha256, "expected": art.sha256, "actual": actual,
            "reason": "" if actual == art.sha256 else "HASH_MISMATCH"}


def verify_custody_chain(db: Session) -> dict:
    prev, n = GENESIS, 0
    for ev in db.query(CustodyEvent).order_by(CustodyEvent.id).all():
        ts = ev.created_at
        cands = {_chain_hash(prev, ev.evidence_id, ev.action, ev.actor, ev.detail, ts.isoformat()),
                 _chain_hash(prev, ev.evidence_id, ev.action, ev.actor, ev.detail,
                             ts.replace(tzinfo=utcnow().tzinfo).isoformat())}
        if ev.prev_hash != prev or ev.event_hash not in cands:
            return {"ok": False, "broken_at": ev.id, "checked": n}
        prev = ev.event_hash
        n += 1
    return {"ok": True, "checked": n}


def build_manifest(db: Session, capture: WebsiteCapture, actor: str) -> EvidenceManifest:
    arts = db.query(EvidenceArtefact).filter_by(capture_id=capture.id).order_by(EvidenceArtefact.id).all()
    items = [{"evidence_id": a.id, "kind": a.kind, "sha256": a.sha256, "size": a.size, "mime": a.mime,
              "source_url": a.source_url, "method": a.method, "captured_at": a.captured_at.isoformat(),
              "parent_evidence_id": a.parent_id, "synthetic": a.is_synthetic} for a in arts]
    manifest = {"capture_id": capture.id, "original_url": capture.original_url, "final_url": capture.final_url,
                "captured_at": capture.captured_at.isoformat(), "synthetic": capture.is_synthetic,
                "items": items,
                "notice": "Integrity record only. Admissibility is for the court; no certificate is implied."}
    raw = json.dumps(manifest, sort_keys=True).encode()
    m = EvidenceManifest(capture_id=capture.id, manifest=manifest, manifest_sha256=sha256_bytes(raw))
    db.add(m)
    db.flush()
    custody(db, None, "MANIFEST_CREATED", actor, {"capture_id": capture.id, "manifest_sha256": m.manifest_sha256,
                                                   "items": len(items)})
    return m


def verify_capture(db: Session, capture_id: int) -> dict:
    arts = db.query(EvidenceArtefact).filter_by(capture_id=capture_id).all()
    results = [verify_artefact(a) for a in arts]
    chain = verify_custody_chain(db)
    return {"capture_id": capture_id, "artefacts": results, "all_ok": all(r["ok"] for r in results),
            "custody_chain": chain}


def export_zip(db: Session, capture_id: int, actor: str) -> bytes:
    m = db.query(EvidenceManifest).filter_by(capture_id=capture_id).order_by(EvidenceManifest.id.desc()).first()
    arts = db.query(EvidenceArtefact).filter_by(capture_id=capture_id).all()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        if m:
            z.writestr("manifest.json", json.dumps(m.manifest, indent=2, sort_keys=True))
            z.writestr("manifest.sha256", m.manifest_sha256)
        for a in arts:
            z.writestr(f"artefacts/{a.id}_{a.kind}_{a.sha256[:12]}", read(a))
        events = db.query(CustodyEvent).order_by(CustodyEvent.id).all()
        z.writestr("custody_log.json", json.dumps(
            [{"id": e.id, "evidence_id": e.evidence_id, "action": e.action, "actor": e.actor, "detail": e.detail,
              "prev_hash": e.prev_hash, "event_hash": e.event_hash, "at": e.created_at.isoformat()}
             for e in events if e.evidence_id in {a.id for a in arts} or e.evidence_id is None], indent=2))
    custody(db, None, "EXPORTED", actor, {"capture_id": capture_id})
    return buf.getvalue()
