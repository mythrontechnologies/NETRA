import json
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..models import AuditEvent, Complaint, ConnectorConfig, Indicator, User, WeightConfig
from ..security import ROLES, PERMISSIONS, hash_password, require
from ..ser import row, rows
from ..services import importer
from ..services.audit import audit, verify_audit_chain
from ..services.extraction_service import run_extraction
from ..services.payments import FLAGS
from .. import seed

router = APIRouter(prefix="/api/admin", tags=["admin"])


class UserIn(BaseModel):
    username: str = Field(pattern=r"^[a-z0-9_.-]{3,40}$")
    display_name: str = Field(min_length=1, max_length=120)
    role: str
    password: str = Field(min_length=10, max_length=200)


@router.get("/users")
def users(db: Session = Depends(get_db), _: User = Depends(require("admin_users"))):
    return {"roles": {k: sorted(v) for k, v in PERMISSIONS.items()}, "items": rows(db.query(User).order_by(User.id), exclude=("password_hash",))}


@router.post("/users")
def create_user(b: UserIn, db: Session = Depends(get_db), actor: User = Depends(require("admin_users"))):
    if b.role not in ROLES:
        raise HTTPException(422, f"role must be one of {list(ROLES)}")
    if db.query(User).filter_by(username=b.username).first():
        raise HTTPException(409, "Username exists")
    u = User(username=b.username, display_name=b.display_name, role=b.role, password_hash=hash_password(b.password))
    db.add(u)
    audit(db, actor.username, "USER_CREATED", f"user:{b.username}", {"role": b.role})
    db.commit()
    return row(u, exclude=("password_hash",))


class UserPatch(BaseModel):
    role: str | None = None
    is_active: bool | None = None


@router.patch("/users/{uid}")
def patch_user(uid: int, b: UserPatch, db: Session = Depends(get_db), actor: User = Depends(require("admin_users"))):
    u = db.get(User, uid)
    if not u:
        raise HTTPException(404, "Not found")
    if u.id == actor.id:
        raise HTTPException(409, "Administrators cannot change their own role/active state")
    if b.role:
        if b.role not in ROLES:
            raise HTTPException(422, "Unknown role")
        u.role = b.role
    if b.is_active is not None:
        u.is_active = b.is_active
    audit(db, actor.username, "USER_UPDATED", f"user:{u.username}", {"role": u.role, "active": u.is_active})
    db.commit()
    return row(u, exclude=("password_hash",))


@router.get("/connectors")
def connectors(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    return rows(db.query(ConnectorConfig).order_by(ConnectorConfig.id))


class ConnIn(BaseModel):
    enabled: bool
    authorisation_ref: str = Field("", max_length=200)


@router.put("/connectors/{cid}")
def set_connector(cid: int, b: ConnIn, db: Session = Depends(get_db), actor: User = Depends(require("admin_connectors"))):
    c = db.get(ConnectorConfig, cid)
    if not c:
        raise HTTPException(404, "Not found")
    if b.enabled and c.institutional and len(b.authorisation_ref.strip()) < 8:
        raise HTTPException(422, "Institutional connectors stay DISABLED unless a valid written authorisation reference is recorded")
    if b.enabled and c.kind in ("INSTITUTIONAL", "FEED") and c.name != "Local blacklist (seeded)":
        raise HTTPException(501, "No implementation of this connector exists in Stage 1; it cannot be enabled")
    c.enabled, c.authorisation_ref = b.enabled, b.authorisation_ref
    c.status = "ENABLED" if b.enabled else "DISABLED"
    audit(db, actor.username, "CONNECTOR_CHANGED", f"connector:{c.name}", {"enabled": b.enabled, "authorisation_ref": b.authorisation_ref})
    db.commit()
    return row(c)


@router.get("/weights")
def weights(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    return {"note": "Expert priors, not calibrated. Every change is logged.", "flags": {n: name for n, name, _ in FLAGS},
            "items": rows(db.query(WeightConfig).order_by(WeightConfig.key))}


class WIn(BaseModel):
    value: float = Field(ge=0, le=1)


@router.put("/weights/{key}")
def set_weight(key: str, b: WIn, db: Session = Depends(get_db), actor: User = Depends(require("admin_weights"))):
    w = db.query(WeightConfig).filter_by(key=key).first()
    if not w:
        raise HTTPException(404, "Unknown weight")
    old = w.value
    w.value, w.updated_by = b.value, actor.username
    audit(db, actor.username, "WEIGHT_CHANGED", key, {"old": old, "new": b.value})
    db.commit()
    return row(w)


@router.get("/audit")
def audit_log(page: int = 1, size: int = 100, db: Session = Depends(get_db), _: User = Depends(require("read_audit"))):
    items = db.query(AuditEvent).order_by(AuditEvent.id.desc()).offset((max(page, 1) - 1) * size).limit(min(size, 500)).all()
    return {"chain": verify_audit_chain(db), "items": rows(items)}


@router.post("/demo/seed")
def demo_seed(db: Session = Depends(get_db), actor: User = Depends(require("reset_demo"))):
    """One-click SYNTHETIC demo reset: wipes the DB + evidence store, reseeds users/intelligence, imports the sample XLSX, runs extraction."""
    try:
        seed.reset_demo(db)
    except PermissionError as e:
        raise HTTPException(409, str(e))
    from ..db import SessionLocal
    with SessionLocal() as d2:
        files = seed.generate_samples(Path(get_settings().evidence_dir).parent / "samples")
        data = files["xlsx"].read_bytes()
        analyst = d2.query(User).filter_by(username="analyst1").first()
        imp = importer.import_file(d2, files["xlsx"].name, data, analyst.id, actor="analyst1")
        d2.commit()
        n = 0
        for c in d2.query(Complaint).filter_by(import_id=imp.id).all():
            run_extraction(d2, c, "system")
            n += 1
        audit(d2, actor.username, "DEMO_RESET", "", {"complaints": imp.new_rows, "duplicates": imp.duplicate_rows})
        d2.commit()
        return {"imported": imp.new_rows, "duplicates": imp.duplicate_rows, "extracted": n, "note": "Synthetic data only. Sessions were reset; log in again."}


@router.post("/demo/inspect-lab")
def inspect_lab(db: Session = Depends(get_db), actor: User = Depends(require("reset_demo"))):
    """Pre-inspect the controlled lab sites so the demo does not wait on the browser."""
    from ..lab.sites import LAB_META
    from ..services.investigate import investigate
    out = []
    for h in ["marina-wealth-kyc.test", "marina-wealth-kyc-2.test", "kaveri-bank-login.test", "growtogether-earn.test", "marinawealth.test",
              "kaveribank.test", "growtogether-legit.test"]:
        ind = db.query(Indicator).filter(Indicator.type.in_(["DOMAIN", "URL"]), Indicator.normalized_value.like(f"%{h}%")).order_by(Indicator.id).first()
        cm = db.get(Complaint, ind.complaint_id) if ind else None
        cap = investigate(db, f"http://{h}/", complaint=cm, actor=actor.username, user_id=actor.id)
        db.commit()
        out.append({"host": h, "capture_id": cap.id, "access_state": cap.access_state})
    return out
