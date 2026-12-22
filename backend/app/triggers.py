"""DB-level append-only enforcement for the audit and custody tables (SQLite and PostgreSQL)."""
from contextlib import nullcontext

from sqlalchemy import text
from sqlalchemy.engine import Engine

TABLES = ["audit_events", "custody_events"]


def _ctx(bind):
    return bind.begin() if isinstance(bind, Engine) else nullcontext(bind)


def install(engine):
    with _ctx(engine) as c:
        if engine.dialect.name == "sqlite":
            for t in TABLES:
                for op in ("UPDATE", "DELETE"):
                    c.execute(text(f"CREATE TRIGGER IF NOT EXISTS trg_{t}_no_{op.lower()} BEFORE {op} ON {t} "
                                   f"BEGIN SELECT RAISE(ABORT, '{t} is append-only'); END;"))
        elif engine.dialect.name == "postgresql":
            c.execute(text("CREATE OR REPLACE FUNCTION netra_append_only() RETURNS trigger AS $$ BEGIN "
                           "RAISE EXCEPTION '% is append-only', TG_TABLE_NAME; END; $$ LANGUAGE plpgsql;"))
            for t in TABLES:
                c.execute(text(f"DROP TRIGGER IF EXISTS trg_{t}_append_only ON {t}"))
                c.execute(text(f"CREATE TRIGGER trg_{t}_append_only BEFORE UPDATE OR DELETE ON {t} "
                               f"FOR EACH ROW EXECUTE FUNCTION netra_append_only()"))


def drop(engine):
    with _ctx(engine) as c:
        if engine.dialect.name == "sqlite":
            for t in TABLES:
                for op in ("update", "delete"):
                    c.execute(text(f"DROP TRIGGER IF EXISTS trg_{t}_no_{op}"))
