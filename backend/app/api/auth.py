import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..models import LoginAttempt, SessionToken, User
from ..security import Auth, PERMISSIONS, _th, create_session, current_auth, verify_password
from ..services.audit import audit

router = APIRouter(prefix="/api/auth", tags=["auth"])
MAX_FAILS = 5
FAIL_WINDOW_S = 600


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=60)
    password: str = Field(min_length=1, max_length=200)


@router.post("/login")
def login(body: Login, response: Response, db: Session = Depends(get_db)):
    now = time.time()
    db.query(LoginAttempt).filter(LoginAttempt.failed_at <= now - FAIL_WINDOW_S).delete()
    db.commit()
    if db.query(LoginAttempt).filter_by(username=body.username).count() >= MAX_FAILS:
        raise HTTPException(429, "Too many failed attempts; try again in 10 minutes")
    u = db.query(User).filter_by(username=body.username).first()
    if not u or not u.is_active or not verify_password(body.password, u.password_hash):
        db.add(LoginAttempt(username=body.username, failed_at=now))
        audit(db, body.username[:60], "LOGIN_FAILED", commit=True)
        raise HTTPException(401, "Invalid credentials")
    token, csrf = create_session(db, u)
    s = get_settings()
    response.set_cookie("netra_session", token, httponly=True, samesite="strict", secure=s.cookie_secure, max_age=s.session_ttl_minutes * 60, path="/")
    audit(db, u.username, "LOGIN", commit=True)
    return {"user": {"id": u.id, "username": u.username, "display_name": u.display_name, "role": u.role}, "csrf_token": csrf,
            "permissions": sorted(PERMISSIONS[u.role])}


@router.get("/me")
def me(auth: Auth = Depends(current_auth)):
    u = auth.user
    return {"user": {"id": u.id, "username": u.username, "display_name": u.display_name, "role": u.role}, "csrf_token": auth.session.csrf_token,
            "permissions": sorted(PERMISSIONS[u.role])}


@router.post("/logout")
def logout(response: Response, auth: Auth = Depends(current_auth), db: Session = Depends(get_db)):
    db.delete(auth.session)
    audit(db, auth.user.username, "LOGOUT", commit=True)
    response.delete_cookie("netra_session")
    return {"ok": True}
