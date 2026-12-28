# NETRA team framework

NETRA is one repository, one `main`, four owners. Each member owns a set of folders and a long-lived area branch. Work lands on `main` only through pull requests (see [CONTRIBUTING.md](CONTRIBUTING.md)). This document is a framework only; it adds no product features. Per-member task packs, architecture and git commands are in [docs/team/](docs/team/ARCHITECTURE.md).

| # | Area | Branch | Owner (fill in) |
|---|------|--------|-----------------|
| 1 | Backend core, API and data | `member-1/backend-core` | Shiv |
| 2 | AI, extraction and scoring | `member-2/ai-scoring` | Narendaren |
| 3 | Frontend and UX | `member-3/frontend` | Yuvaa |
| 4 | Security, forensics, infra and docs | `member-4/security-infra` | Dinakaran |

## 1. Backend core, API and data (`member-1/backend-core`)
Owns the FastAPI app, database, auth/RBAC, case workflow and reporting.
- `backend/app/main.py, config.py, db.py, models.py, security.py, seed.py, ser.py, triggers.py`
- `backend/app/api/**` (auth, complaints, cases, intel, admin, deps)
- `backend/app/services/`: `importer.py, review.py, reports.py, dossier.py, audit.py`
- `backend/alembic/**`, `backend/requirements*.txt`, `backend/pytest.ini`
- Tests: `test_import.py, test_workflow.py, test_smoke.py, conftest.py, helpers.py`

## 2. AI, extraction and scoring (`member-2/ai-scoring`)
Owns turning complaints into indicators and scores: deterministic and local-LLM extraction, classification, risk engine, payments, brand and intel logic.
- `backend/app/extraction/**`
- `backend/app/services/`: `extraction_service.py, classify.py, risk.py, indicators.py, payments.py, brands.py, intel.py, htmlanalysis.py`
- Tests: `test_extraction.py, test_risk.py`
- Future calibration and benchmarking work (Stage 2 roadmap in `docs/status.md`).

## 3. Frontend and UX (`member-3/frontend`)
Owns the React/TypeScript UI, i18n (Tamil), accessibility and browser smoke tests.
- `frontend/**` (pages, components, `api.ts`, `auth.tsx`, `i18n.tsx`, vitest tests)
- `e2e/**`
- `docs/user-guide.md`, `docs/demo-script.md`

## 4. Security, forensics, infra and docs (`member-4/security-infra`)
Owns safe inspection, evidence integrity, monitoring, the synthetic lab, deployment and project documentation.
- `backend/app/services/`: `ssrf.py, inspector.py, investigate.py, evidence.py, monitoring.py`
- `backend/app/lab/**`
- `backend/Dockerfile, docker-compose.yml, .env.example, .gitignore`, CI (`.github/**`, when added)
- `backend/tests/test_security.py`
- `docs/architecture.md, docs/setup.md, docs/status.md, docs/traceability.md`, `README.md`, `LICENSE`, this file and `CONTRIBUTING.md`

Files not listed belong to the owner of the nearest listed folder; if unclear, ask in the PR.

## Interfaces between areas
Cross-area changes must go through these seams, and a change to a seam needs review from both sides.

| Seam | Producer → consumer | Contract |
|------|--------------------|----------|
| Extraction output | 2 → 1 | `extraction_service` returns validated indicator records (type, value, exact span, confidence, source); member 1 persists them via `models.py`. |
| Scoring | 2 → 1, 3 | `risk.py` is pure: evidence/indicators in, per-dimension scores, tier, floors and reasons out. No DB or network access inside it. |
| Inspection | 4 → 1, 2 | `inspector`/`investigate` return evidence ids and observations; every network fetch goes through `ssrf.safe_fetch`. Nothing else may fetch URLs. |
| Evidence and audit | 4 ↔ 1 | Evidence CAS and custody/audit tables are append-only and hash-chained; schema changes need member 4 sign-off. |
| REST API | 1 → 3 | Routes under `backend/app/api/` and types in `frontend/src/api.ts`. A breaking API change lands in the same PR or is announced to member 3 first. |
| DB schema | 1 owns | Any `models.py` change ships with an Alembic migration. Others request schema changes from member 1. |
| Infra and config | 4 → all | New environment variables are added to `.env.example` and `docs/setup.md` by the PR author, reviewed by member 4. |

## Ground rules that apply to everyone
- No new product features while the team framework is being adopted; fix, test, document or refactor within your area.
- Do not invent the official Police PDF requirements; traceability stays provisional until it is supplied.
- Keep `docs/status.md` honest (Implemented / Partial / Deferred) when behaviour changes.
