"""Shared limit/offset handling. The older page/size parameters keep working."""
from fastapi import Response

TOTAL_HEADER = "X-Total-Count"


def paginate(query, response: Response, *, limit: int | None, offset: int | None,
             page: int = 1, size: int, max_size: int):
    """Set X-Total-Count and return the query for one page. limit/offset win over page/size."""
    size = max(1, min(size if limit is None else limit, max_size))
    start = (max(page, 1) - 1) * size if offset is None else max(offset, 0)
    response.headers[TOTAL_HEADER] = str(query.order_by(None).count())
    return query.offset(start).limit(size)
