import time

from app.models import LoginAttempt
from tests.helpers import login


def _fail(client, username="analyst1"):
    return client.post("/api/auth/login", json={"username": username, "password": "wrong"})


def test_locks_after_five_failures(client):
    assert [_fail(client).status_code for _ in range(5)] == [401] * 5
    r = client.post("/api/auth/login", json={"username": "analyst1", "password": "test-pass-123"})
    assert r.status_code == 429
    login(client, "analyst2")  # other users are not affected


def test_lockout_is_stored_in_database(client, db):
    from fastapi.testclient import TestClient
    from app.main import app
    for _ in range(5):
        _fail(client)
    db.expire_all()
    assert db.query(LoginAttempt).filter_by(username="analyst1").count() == 5
    assert _fail(TestClient(app, base_url="http://localhost")).status_code == 429


def test_old_failures_expire(client, db):
    db.add_all([LoginAttempt(username="analyst1", failed_at=time.time() - 601) for _ in range(5)])
    db.commit()
    login(client)
    db.expire_all()
    assert db.query(LoginAttempt).count() == 0
