"""Authentication, sessions, CSRF and server-side RBAC."""
from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import timedelta

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .models import SessionToken, User, utcnow

ROLES = {
    "L1_ANALYST": "Level 1 Analyst",
    "L2_VERIFIER": "Level 2 Verifier",
    "SUPERVISOR": "Supervisor",
    "DIG_APPROVER": "DIG-level Approver",
    "ADMIN": "Administrator",
    "AUDITOR": "Auditor",
}

_READ = {"read"}
PERMISSIONS: dict[str, set[str]] = {
    "L1_ANALYST": _READ | {"import", "extract", "inspect", "review", "propose_scam", "monitor_register", "report",
                           "notice_draft", "confirm_suspicious", "lab_control", "evidence_export"},
    "L2_VERIFIER": _READ | {"review", "verify_scam", "evidence_export", "report", "notice_draft", "inspect", "set_domain_status"},
    "SUPERVISOR": _READ | {"assign", "reopen", "report", "monitor_register", "stats", "set_domain_status", "evidence_export"},
    "DIG_APPROVER": _READ | {"approve_notice", "report"},
    "ADMIN": _READ | {"admin_users", "admin_weights", "admin_connectors", "reset_demo", "monitor_register", "lab_control", "admin_blacklist"},
    "AUDITOR": _READ | {"read_audit"},
}


def has_perm(role: str, perm: str) -> bool:
    return perm in PERMISSIONS.get(role, set())


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt, dk = stored.split("$")
        calc = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(calc.hex(), dk)
    except Exception:
        return False


def _th(token: str) -> str:
    return hashlib.sha256((get_settings().secret_key + token).encode()).hexdigest()


def create_session(db: Session, user: User) -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    db.add(SessionToken(token_hash=_th(token), csrf_token=csrf, user_id=user.id,
                        expires_at=utcnow() + timedelta(minutes=get_settings().session_ttl_minutes)))
    db.commit()
    return token, csrf


class Auth:
    def __init__(self, user: User, session: SessionToken):
        self.user, self.session = user, session


def current_auth(request: Request, db: Session = Depends(get_db)) -> Auth:
    token = request.cookies.get("netra_session")
    if not token:
        raise HTTPException(401, "Not authenticated")
    s = db.query(SessionToken).filter_by(token_hash=_th(token)).first()
    exp = s.expires_at if s else None
    if exp is not None and exp.tzinfo is None:
        exp = exp.replace(tzinfo=utcnow().tzinfo)
    if not s or exp < utcnow():
        raise HTTPException(401, "Session expired")
    user = db.get(User, s.user_id)
    if not user or not user.is_active:
        raise HTTPException(401, "Account disabled")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        sent = request.headers.get("x-csrf-token", "")
        if not hmac.compare_digest(sent, s.csrf_token):
            raise HTTPException(403, "CSRF token missing or invalid")
    return Auth(user, s)


def require(perm: str):
    """Server-side permission check. Role comes from the DB user record, never from the client."""
    def dep(auth: Auth = Depends(current_auth)) -> User:
        if not has_perm(auth.user.role, perm):
            raise HTTPException(403, f"Role {auth.user.role} lacks permission '{perm}'")
        return auth.user
    return dep
