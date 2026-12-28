# Member 1: Shiv, Backend core engineer

Area branch: `member-1/backend-core`. See `ARCHITECTURE.md` for diagrams and contracts, `WORKFLOW.md` for git.

## Ownership
`backend/app/{main,config,db,models,security,seed,ser,triggers}.py`, `backend/app/api/**`, `services/{importer,review,reports,dossier,audit}.py`, `backend/alembic/**`, `backend/requirements*.txt`, `backend/pytest.ini`, tests `test_import.py`, `test_workflow.py`, `test_smoke.py`, `conftest.py`, `helpers.py`.

## What already exists (verified in code, Stage 1)
Auth (scrypt, server-side sessions, CSRF, lockout, 6 roles), 35 SQLAlchemy models, Alembic baseline `0001_initial_schema.py`, XLSX/CSV import with dedupe, all routers listed in ARCHITECTURE 8.2, review/propose/verify workflow, PDF/DOCX/CSV/XLSX reports, notices, audit. Known gaps from `docs/status.md`: login lockout state is **in-memory** (lost on restart, not shared across workers), PostgreSQL path untested, no pagination contract documented.

## Tasks

### T1-1 Baseline run and API contract snapshot (P0, do first)
- Objective: prove the restored tree works on your machine and freeze the API contract Yuvaa and Narendaren build against.
- Steps:
```bash
git fetch origin && git checkout member-1/backend-core && git merge origin/main
cd backend && python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q                       # lead saw 136 passed, 1 skipped, 1 failed (missing qrcode). Report YOUR real result.
uvicorn app.main:app --port 8000
curl -s localhost:8000/api/openapi.json -o ../docs/team/openapi-snapshot.json
```
- Known failure to fix in this task: a fresh install fails `test_payment_detection_marina` because `qrcode` (imported in `app/lab/sites.py`) is missing from `requirements.txt`/`requirements-dev.txt`. Add it (check whether it needs Pillow, which `pip` pulls in as an extra: `qrcode[pil]`), re-run, and paste the result. Inform Dinakaran because the import is in `lab/`.
- Output: `docs/team/openapi-snapshot.json` (committed), PR "Add OpenAPI snapshot", real pytest output in the PR.
- Acceptance: pytest result pasted; snapshot loads at `/api/docs`; Yuvaa confirms `frontend/src/api.ts` calls match.
- Dependencies: this PR merged.

### T1-2 Persistent login lockout (P1)
- Why: lockout in memory is a known gap; restart resets attackers' counters. Auth changes need Dinakaran's approval.
- Files: `backend/app/models.py` (add `LoginAttempt` or columns on `User`), `backend/alembic/versions/0002_login_lockout.py`, `backend/app/api/auth.py`, `backend/app/security.py`, test in `tests/test_workflow.py` (or new `tests/test_lockout.py`).
- Today lockout is the module-level dict `_FAILS` in `backend/app/api/auth.py` (5 failures in 600 s per username returns 429). Replace it with a DB-backed counter; write the migration against the actual `User`/models code, not this document.
- Acceptance: failed-login count survives an app restart in a test; migration upgrades and downgrades cleanly (`alembic upgrade head && alembic downgrade -1`); existing 44 security tests still pass.

### T1-3 List endpoint conventions (P1)
- Objective: consistent `limit`/`offset` and a total count on large lists (`/api/complaints`, `/api/indicators`, `/api/domains`, `/api/evidence`) without breaking current clients.
- Rule: additive only. Keep the current response shape; add `limit`/`offset` query params with safe defaults and an `X-Total-Count` response header, so `api.ts` keeps working. Tell Yuvaa the header name in the PR.
- Acceptance: tests for default, explicit limit, over-limit (clamped), and unchanged body shape.

### T1-4 PostgreSQL verification (P1, with Dinakaran)
- Objective: Stage 1 never ran on PostgreSQL. Run the suite against it and fix dialect issues in models/migrations (triggers in `triggers.py` are the most likely problem; Dinakaran signs off on trigger changes).
```bash
docker run --rm -d --name pgtest -e POSTGRES_PASSWORD=x -e POSTGRES_USER=netra -e POSTGRES_DB=netra -p 5433:5432 postgres:16
export NETRA_DATABASE_URL=postgresql+psycopg2://netra:x@127.0.0.1:5433/netra
cd backend && alembic upgrade head && pytest -q
```
  (`conftest.py` currently forces SQLite via `NETRA_DATABASE_URL`; to run against Postgres add an opt-in env switch rather than editing the default.)
- Acceptance: pasted result of migration + test run, list of dialect fixes. If you have no Docker, say so and hand to Dinakaran; do not report it as done.

### T1-5 API documentation (P2)
- Add `docs/api.md` describing auth flow, error shape, pagination header and the review state machine (propose → verify, reasons, roles), derived from `/api/docs`. No invented endpoints.

## Testing requirements
Unit and API tests via `pytest -q`; auth/RBAC tests exist in `test_security.py` (owner Dinakaran, co-review required); import/report tests in `test_import.py`/`test_workflow.py`; DB tests: migration up/down on SQLite and Postgres.

## Integration points
- Yuvaa: API contract (T1-1), pagination header (T1-3).
- Narendaren: new columns/tables for AI outputs, requested via PR comment, migrated by you.
- Dinakaran: triggers, auth, `.env.example` for new variables.

## Completion criteria
All five tasks merged with real command output in each PR; `docs/status.md` updated for lockout and Postgres rows only if actually verified.

## Progress questions (answer with evidence: commit/PR links, test output)
1. Which backend modules have you run, and what did `pytest -q` print on your machine?
2. Which endpoints did you call manually (paste a response)?
3. Where is the lockout state today and how does your design persist it?
4. How do imports, reviews and reports connect (which tables and which service functions)?
5. Which tests fail on PostgreSQL, if any?
6. Is the API snapshot ready for Yuvaa and Narendaren?
7. What would you change in the schema and why?
