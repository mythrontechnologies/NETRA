# Setup

## Requirements
Python 3.11+, Node 20+, Chromium (via `playwright install chromium`, or set `NETRA_CHROMIUM_PATH`). PostgreSQL optional (SQLite is the default for dev/tests). Ollama optional.

## Run locally
1. `cd backend && pip install -r requirements-dev.txt && playwright install chromium`
2. `cd frontend && npm ci && npm run build` (the backend serves `frontend/dist`; for hot reload use `npm run dev`, which proxies `/api` to port 8000)
3. `cd backend && uvicorn app.main:app --port 8000`. On startup it runs `alembic upgrade head`, seeds roles and demo users, and starts the monitoring scheduler thread.
4. Sign in as one of: `analyst1`/`analyst2` (L1), `verifier1` (L2), `supervisor1`, `approver1` (DIG approver), `admin`, `auditor1` (see `backend/app/seed.py`). Password: `NETRA_DEMO_PASSWORD` (default `netra-demo-2026`). **Change it for anything beyond a demo.**
5. Administration → *Reset and reseed synthetic demo*, then *Pre-inspect lab sites*.

The synthetic lab sites (`*.test`) are served by the same app by Host header; the inspector resolves allow-listed `.test` names only to `NETRA_LAB_HOST:NETRA_LAB_PORT` (default 127.0.0.1:8000, so run the app on port 8000 or set `NETRA_LAB_PORT`). A standalone lab: `uvicorn app.lab.server:app --port 8001`.

## Local language model (optional)
```bash
ollama pull qwen2.5:3b-instruct   # then NETRA_LLM_BASE_URL=http://127.0.0.1:11434/v1
```
The endpoint must be a local host. The header shows `LOCAL MODEL ACTIVE`, `DETERMINISTIC FALLBACK` or `MODEL UNAVAILABLE`. **A real model has not been exercised in the authoring environment**; the LLM layer is tested with a mocked endpoint.

## Configuration (env, prefix `NETRA_`)
`DATABASE_URL`, `EVIDENCE_DIR`, `SECRET_KEY`, `COOKIE_SECURE`, `LLM_ENABLED/BASE_URL/MODEL`, `LAB_*`, `PUBLIC_LOOKUPS_ENABLED` (default false; live DNS/RDAP/TLS contacts third parties), `MONITORING_ALLOW_PUBLIC` (default false), `MONITORING_TICK_SECONDS`, `ALLOW_DEMO_RESET`, `INSPECT_*` limits. See `.env.example`.

## Docker (untested)
`cp .env.example .env && docker compose up --build`, then `docker compose exec ollama ollama pull qwen2.5:3b-instruct`. Validate with `docker compose config` first. Postgres has not been run against the migration here.

## Tests
`pytest -q` in `backend/`; `npm test` in `frontend/`; `NODE_PATH=$(npm root -g) node e2e/smoke.js` with the server running (needs Playwright for Node).
