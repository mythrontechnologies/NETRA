import json

from fastapi import APIRouter, Depends, File, Form, HTTPException, Response, UploadFile
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from ..db import get_db
from ..extraction import llm as llmmod
from ..models import Complaint, ComplaintImport, Indicator, LLMExtraction, User
from ..security import current_auth, require
from ..ser import row, rows
from ..services import importer, intel
from ..services.audit import audit
from ..services.extraction_service import run_extraction
from .pagination import paginate

router = APIRouter(prefix="/api", tags=["complaints"])


@router.post("/complaints/preview")
async def preview(file: UploadFile = File(...), _: User = Depends(require("import"))):
    data = await file.read(importer.get_settings().max_upload_bytes + 1)
    try:
        headers, recs = importer.read_rows(file.filename or "upload", data)
    except importer.ImportError_ as e:
        raise HTTPException(422, str(e))
    return {"headers": headers, "suggested_mapping": importer.suggest_mapping(headers), "row_count": len(recs), "sample": recs[:3]}


@router.post("/complaints/import")
async def import_(file: UploadFile = File(...), mapping: str = Form("{}"), run_extraction_now: bool = Form(True),
                  db: Session = Depends(get_db), user: User = Depends(require("import"))):
    data = await file.read(importer.get_settings().max_upload_bytes + 1)
    try:
        mp = json.loads(mapping or "{}")
        if not isinstance(mp, dict):
            raise ValueError
        imp = importer.import_file(db, file.filename or "upload", data, user.id, mp, actor=user.username)
    except importer.ImportError_ as e:
        db.rollback()
        raise HTTPException(422, str(e))
    except ValueError:
        db.rollback()
        raise HTTPException(422, "mapping must be a JSON object")
    db.commit()
    stats = {"extracted": 0}
    if run_extraction_now:
        for c in db.query(Complaint).filter_by(import_id=imp.id).all():
            run_extraction(db, c, user.username)
            stats["extracted"] += 1
        db.commit()
    return {"import": row(imp), "extraction": stats}


@router.get("/imports")
def imports(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    return rows(db.query(ComplaintImport).order_by(ComplaintImport.id.desc()).limit(100))


@router.get("/complaints")
def list_complaints(response: Response, q: str = "", page: int = 1, size: int = 25, limit: int | None = None, offset: int | None = None,
                    db: Session = Depends(get_db), _: User = Depends(require("read"))):
    qry = db.query(Complaint)
    if q:
        like = f"%{q}%"
        qry = qry.filter(or_(Complaint.complaint_ref.like(like), Complaint.narrative.like(like), Complaint.category.like(like)))
    total = qry.count()
    items = paginate(qry.order_by(Complaint.id.desc()), response, limit=limit, offset=offset, page=page, size=size, max_size=100).all()
    counts = dict(db.query(Indicator.complaint_id, func.count()).filter(Indicator.complaint_id.in_([c.id for c in items] or [0])).group_by(Indicator.complaint_id).all())
    return {"total": total, "items": [{**row(c, exclude=("original_record", "narrative", "suspect_details")), "indicator_count": counts.get(c.id, 0),
                                       "narrative_preview": c.narrative[:160]} for c in items]}


@router.get("/complaints/{cid}")
def complaint(cid: int, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    c = db.get(Complaint, cid)
    if not c:
        raise HTTPException(404, "Not found")
    inds = db.query(Indicator).filter_by(complaint_id=cid).order_by(Indicator.source_field, Indicator.span_start).all()
    ex = db.query(LLMExtraction).filter_by(complaint_id=cid).order_by(LLMExtraction.id.desc()).first()
    out = []
    for i in inds:
        d = row(i)
        if i.type in ("DOMAIN", "URL"):
            from ..extraction.deterministic import registered_domain
            from urllib.parse import urlsplit
            host = (urlsplit(i.normalized_value).hostname or i.normalized_value) if "://" in i.normalized_value else i.normalized_value
            dm = db.query(intel.Domain).filter_by(name=host).first()
            d["domain_status"], d["blacklist_status"] = (dm.status, dm.blacklist_status) if dm else (None, None)
        elif i.type in ("UPI", "PHONE", "EMAIL"):
            d["blacklist_status"], d["blacklist_source"] = intel.indicator_blacklist(db, i.type, i.normalized_value)
        out.append(d)
    return {"complaint": row(c), "indicators": out, "llm": row(ex) if ex else None, "ai_mode": ex.mode if ex else None}


@router.post("/complaints/{cid}/extract")
def extract(cid: int, use_llm: bool = True, db: Session = Depends(get_db), user: User = Depends(require("extract"))):
    c = db.get(Complaint, cid)
    if not c:
        raise HTTPException(404, "Not found")
    r = run_extraction(db, c, user.username, use_llm=use_llm)
    db.commit()
    return r


@router.get("/ai/status")
def ai_status(_: User = Depends(require("read"))):
    s = llmmod.get_settings()
    return {"mode": llmmod.probe(), "model": s.llm_model, "endpoint": s.llm_base_url, "enabled": s.llm_enabled,
            "guards": ["source-span validation", "JSON-schema validation", "no tools/network/DB", "no status or score changes", "local endpoints only"]}


@router.get("/indicators")
def indicators(response: Response, type: str = "", q: str = "", page: int = 1, size: int = 50, limit: int | None = None,
               offset: int | None = None, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    qry = db.query(Indicator.type, Indicator.normalized_value, func.count(func.distinct(Indicator.complaint_id)).label("complaints"),
                   func.count().label("mentions"), func.max(Indicator.method).label("method"))
    if type:
        qry = qry.filter(Indicator.type == type)
    if q:
        qry = qry.filter(Indicator.normalized_value.like(f"%{q}%"))
    qry = qry.group_by(Indicator.type, Indicator.normalized_value)
    total = qry.count()
    ordered = qry.order_by(func.count(func.distinct(Indicator.complaint_id)).desc(), Indicator.type, Indicator.normalized_value)
    items = paginate(ordered, response, limit=limit, offset=offset, page=page, size=size, max_size=200).all()
    out = []
    for t, v, c, m, meth in items:
        bl = intel.indicator_blacklist(db, t if t in ("UPI", "DOMAIN") else "OTHER", v)
        out.append({"type": t, "value": v, "complaints": c, "mentions": m, "blacklist_status": bl[0], "blacklist_source": bl[1]})
    return {"total": total, "items": out}
