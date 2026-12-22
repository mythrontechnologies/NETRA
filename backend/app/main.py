"""NETRA FastAPI application."""
from __future__ import annotations

import logging
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .api import admin, auth, cases, complaints, intel as intel_api
from .config import get_settings
from .db import SessionLocal, engine
from .lab import sites as lab
from .models import User

log = logging.getLogger("netra")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
_stop = threading.Event()


def init_db():
    from alembic import command
    from alembic.config import Config
    root = Path(__file__).resolve().parent.parent
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "alembic"))
    command.upgrade(cfg, "head")
    from .seed import seed_base
    with SessionLocal() as db:
        if not db.query(User).count():
            seed_base(db)
            log.info("Seeded base roles, demo users, connectors and synthetic blacklist")


def _scheduler():
    from .services import monitoring
    while not _stop.wait(get_settings().monitoring_tick_seconds):
        try:
            with SessionLocal() as db:
                n = monitoring.run_due(db)
                if n:
                    log.info("monitoring: %d snapshot(s)", n)
        except Exception:
            log.exception("scheduler tick failed")


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = get_settings()
    if s.secret_key == "change-me-in-production":
        log.warning("NETRA_SECRET_KEY is the default; set a random value for any non-demo deployment")
    init_db()
    th = None
    if s.monitoring_scheduler_enabled:
        _stop.clear()
        th = threading.Thread(target=_scheduler, daemon=True, name="netra-monitor")
        th.start()
    yield
    _stop.set()


app = FastAPI(title="NETRA", version="0.1.0", lifespan=lifespan, docs_url="/api/docs", openapi_url="/api/openapi.json")


@app.middleware("http")
async def lab_and_security(request: Request, call_next):
    s = get_settings()
    host = request.headers.get("host", "").split(":")[0].lower()
    if s.lab_enabled and host in s.lab_hosts:  # synthetic lab sites, selected by Host header only
        r = lab.render(host, request.url.path)
        if r is None:
            return Response("not found", status_code=404)
        st, h, body = r
        return Response(body, status_code=st, headers=h)
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > s.max_upload_bytes + 2_000_000:
        return JSONResponse({"detail": "Request too large"}, status_code=413)
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Content-Security-Policy", "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
    if request.url.path.startswith("/api/"):
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp


for r in (auth.router, complaints.router, cases.router, intel_api.router, admin.router):
    app.include_router(r)


@app.get("/api/health")
def health():
    try:
        with engine.connect() as c:
            c.exec_driver_sql("select 1")
        db_ok = True
    except Exception:
        db_ok = False
    return {"status": "ok" if db_ok else "degraded", "database": db_ok, "version": app.version, "time": time.time()}


_dist = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
if _dist.exists():
    app.mount("/assets", StaticFiles(directory=_dist / "assets"), name="assets")

    @app.get("/{path:path}")
    def spa(path: str):
        if path.startswith("api/"):
            return JSONResponse({"detail": "Not found"}, status_code=404)
        f = (_dist / path).resolve()
        if path and f.is_file() and _dist in f.parents:
            return FileResponse(f)
        return FileResponse(_dist / "index.html")
