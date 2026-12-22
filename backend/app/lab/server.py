"""Stand-alone synthetic lab server: `uvicorn app.lab.server:app --port 8001`. Serves the fictional *.test sites by Host header."""
from fastapi import FastAPI, Request, Response

from . import sites

app = FastAPI(title="NETRA synthetic lab", docs_url=None, openapi_url=None)


@app.api_route("/{path:path}", methods=["GET", "HEAD"])
def serve(request: Request, path: str):
    host = request.headers.get("host", "").split(":")[0].lower()
    r = sites.render(host, "/" + path)
    if r is None:
        return Response("unknown synthetic host", status_code=404)
    st, h, body = r
    return Response(body, status_code=st, headers=h)
