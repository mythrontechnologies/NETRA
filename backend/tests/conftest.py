import os
import socket
import tempfile
import threading
import time
from pathlib import Path

import pytest

_tmp = tempfile.mkdtemp(prefix="netra-test-")
# Opt-in PostgreSQL run. The tests DROP ALL TABLES, so point this at a throwaway database only.
os.environ["NETRA_DATABASE_URL"] = os.environ.get("NETRA_TEST_DATABASE_URL") or f"sqlite:///{_tmp}/test.db"
os.environ["NETRA_EVIDENCE_DIR"] = f"{_tmp}/evidence"
os.environ["NETRA_LLM_ENABLED"] = "false"
os.environ["NETRA_MONITORING_SCHEDULER_ENABLED"] = "false"
os.environ["NETRA_PUBLIC_LOOKUPS_ENABLED"] = "false"
os.environ["NETRA_SECRET_KEY"] = "test-secret"
Path(_tmp, "evidence").mkdir()


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


LAB_PORT = _free_port()
os.environ["NETRA_LAB_PORT"] = str(LAB_PORT)

from app.config import get_settings  # noqa: E402

get_settings.cache_clear()


@pytest.fixture(scope="session", autouse=True)
def lab_server():
    import uvicorn
    from app.lab.server import app
    cfg = uvicorn.Config(app, host="127.0.0.1", port=LAB_PORT, log_level="warning")
    srv = uvicorn.Server(cfg)
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", LAB_PORT), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    yield
    srv.should_exit = True


@pytest.fixture()
def db():
    from app import models, triggers  # noqa: F401
    from app.db import Base, SessionLocal, engine
    triggers.drop(engine)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    from app.seed import seed_base
    with SessionLocal() as s:
        seed_base(s, "test-pass-123")
        # lab variant state is reset per test
        from app.lab import sites
        try:
            sites._STATE_FILE().unlink()
        except FileNotFoundError:
            pass
        yield s


@pytest.fixture()
def client(db):
    from fastapi.testclient import TestClient
    from app.main import app
    yield TestClient(app, base_url="http://localhost")  # no lifespan: schema is created by the db fixture


@pytest.fixture()
def as_user(client):
    from tests.helpers import login

    def _as(username):
        client.cookies.clear()
        return login(client, username)
    return _as
