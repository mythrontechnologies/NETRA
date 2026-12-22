from datetime import date, datetime
from sqlalchemy import inspect as sa_inspect


def row(obj, exclude: tuple = (), only: tuple | None = None) -> dict:
    out = {}
    for c in sa_inspect(obj).mapper.column_attrs:
        k = c.key
        if k in exclude or (only and k not in only):
            continue
        v = getattr(obj, k)
        out[k] = v.isoformat() if isinstance(v, (datetime, date)) else v
    return out


def rows(objs, **kw) -> list[dict]:
    return [row(o, **kw) for o in objs]
