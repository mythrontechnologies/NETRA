# NETRA team architecture, ownership and contracts

Audience: Shiv (backend), Narendaren (AI), Yuvaa (frontend), Dinakaran (security/infra). Written against the code in the repo (Stage 1, PR #2), not against assumptions. Where a feature is Partial or Deferred, `docs/status.md` is the source of truth.

## 0. Repository state you must know first

- `main` currently has **no files**: commit `1b3cceb` ("Clean repository - remove all existing files") deleted everything after Stage 1 was merged in PR #2 (merge 2026-12-22). This PR restores the Stage 1 tree (PR #2 head `3222c04`) and adds `TEAM.md`, `CONTRIBUTING.md` and `docs/team/`. Nobody should work until this PR is merged, because `member-*` branches point at the old empty "Initial commit".
- Stack (do not change without a team decision): FastAPI + SQLAlchemy + Alembic (SQLite dev, PostgreSQL via Compose), React 18/TypeScript/Vite/Tailwind/vitest, local Ollama LLM (`qwen2.5:3b-instruct`), disposable Chromium via Playwright for inspection.
- Author-reported (`docs/status.md`): backend 137 pass / 1 skip, frontend 4 vitest tests. **Lead re-ran the backend on the restored tree (Python 3.13, fresh venv from `requirements-dev.txt`): 136 passed, 1 skipped, 1 failed.** The failure is `tests/test_workflow.py::test_payment_detection_marina` with `ModuleNotFoundError: No module named 'qrcode'`: `app/lab/sites.py` imports `qrcode`, which is not in `requirements*.txt`. Fix is assigned to Shiv in T1-1. Frontend and e2e were not re-run by the lead. Docker/Compose, PostgreSQL and a real LLM run were **never executed**.

## 1. High-level system architecture

```mermaid
flowchart LR
  subgraph Browser
    UI[React/TS UI<br/>22 pages, EN/TA]
  end
  subgraph NETRA["netra container (FastAPI :8000)"]
    API[api/*.py routers<br/>auth, complaints, cases, intel, admin]
    SVC[services/*<br/>importer, review, reports, dossier]
    AI[extraction/*, extraction_service<br/>risk, classify, payments, indicators]
    SEC[ssrf.safe_fetch, inspector,<br/>investigate, evidence, monitoring]
    LAB[lab/* synthetic .test sites]
    DB[(SQLAlchemy<br/>SQLite / PostgreSQL)]
    CAS[(Evidence CAS<br/>sha256 files)]
  end
  LLM[Ollama local LLM<br/>no external provider]
  CHR[Disposable Chromium<br/>dead proxy, fail-closed]
  UI -- "/api, cookie + X-CSRF-Token" --> API
  API --> SVC --> DB
  SVC --> AI --> DB
  AI -- "proposals only" --> LLM
  SVC --> SEC
  SEC --> CHR
  SEC --> CAS
  SEC --> DB
  SEC -- "only via safe_fetch" --> LAB
```

## 2. Backend request flow

```mermaid
sequenceDiagram
  participant U as UI (api.ts)
  participant M as main.py middleware
  participant R as api router
  participant D as deps/security (auth, RBAC, CSRF)
  participant S as service
  participant DB as DB
  U->>M: HTTP /api/... (cookie, X-CSRF-Token on non-GET)
  M->>M: size limit, security headers, lab Host routing
  M->>R: request
  R->>D: session + permission + CSRF check
  D-->>R: user or 401/403
  R->>S: call service (pure logic + db session)
  S->>DB: read/write, append audit event
  S-->>R: result
  R-->>U: JSON; errors as {"detail": "..."}
```

## 3. AI processing flow

```mermaid
flowchart TD
  A[Complaint text<br/>importer.py] --> B[deterministic.extract<br/>exact spans, Tamil digits]
  B --> C{LLM enabled and<br/>local endpoint?}
  C -- yes --> D[llm.py proposal<br/>JSON schema, injection flags]
  C -- no --> F[MODE: DETERMINISTIC FALLBACK]
  D --> E[Validation: span must quote source,<br/>type allow-list, CONTEXT_ONLY types]
  E --> G[Indicator rows]
  F --> G
  G --> H[inspect + payments.detect<br/>evidence-linked findings]
  H --> I[risk.compute<br/>5 dimensions, floors, tiers, NOT ASSESSED]
  I --> J[classify.classify<br/>website type + fraud label]
  J --> K[Case + proposal<br/>human verification required]
```

## 4. Frontend-to-backend communication

```mermaid
flowchart LR
  P["pages/*.tsx"] --> H["api.ts: api, download"]
  H -- "fetch, same-origin cookie" --> E["/api/* endpoints"]
  A["auth.tsx: login, me, setCsrf"] --> H
  I["i18n.tsx: t key, en/ta"] --> P
  H -- "ApiError(status, detail)" --> P
```

## 5. Security and evidence flow

```mermaid
flowchart TD
  U[URL from indicator] --> V[ssrf.validate_url<br/>scheme/port allow-list, no creds,<br/>private/loopback/metadata IPs refused]
  V --> F[safe_fetch: DNS pinned,<br/>each redirect re-validated, size/count limits]
  F --> I[inspector: Chromium on dead proxy,<br/>subrequests via safe_fetch, non-GET aborted]
  I --> ST[evidence.store: sha256 CAS]
  ST --> CU[custody event, hash-chained,<br/>append-only DB trigger]
  ST --> MF[build_manifest]
  MF --> EX[export_zip / verify_capture]
  AU[audit events, append-only] -.-> CU
```

## 6. Deployment architecture

```mermaid
flowchart LR
  subgraph compose["docker-compose.yml (UNTESTED)"]
    N[netra :8000 -> 127.0.0.1] --> PG[(postgres:16)]
    N --> OL[ollama]
    N --> EV[(evidence volume)]
  end
  Dev[developer laptop: SQLite + uvicorn + vite] -.-> N
```

## 7. File ownership (non-overlapping)

Authoritative list is `TEAM.md`; summary:

| Member | Owns | Must ask before touching |
|---|---|---|
| Shiv | `backend/app/{main,config,db,models,security,seed,ser,triggers}.py`, `api/**`, `services/{importer,review,reports,dossier,audit}.py`, `alembic/**`, requirements, `pytest.ini`, tests `test_import/test_workflow/test_smoke`, `conftest.py`, `helpers.py` | Dinakaran for `security.py`, `api/deps.py`, DB triggers |
| Narendaren | `backend/app/extraction/**`, `services/{extraction_service,classify,risk,indicators,payments,brands,intel,htmlanalysis}.py`, `test_extraction.py`, `test_risk.py`, new `backend/tests/ai/**` | Shiv for any new table/column |
| Yuvaa | `frontend/**`, `e2e/**`, `docs/user-guide.md`, `docs/demo-script.md` | Shiv for API changes |
| Dinakaran | `services/{ssrf,inspector,investigate,evidence,monitoring}.py`, `lab/**`, `Dockerfile`, `docker-compose.yml`, `.env.example`, `.github/**`, `test_security.py`, `docs/{architecture,setup,status,traceability}.md`, `README.md` | Shiv for `/api/*` changes |

Note on the brief: "payment integration" here means **payment-identifier intelligence** (`services/payments.py`: UPI/crypto/QR extraction, 16 red flags, gateway indicator). NETRA does not take payments, and no gateway integration exists or is planned in Stage 1. Narendaren owns that module.

## 8. Shared contracts

### 8.1 Error and auth conventions (already implemented, keep)
- Errors: HTTP status + JSON `{"detail": "<string>"}`; `api.ts` turns it into `ApiError(status, detail)`. 401 = not logged in, 403 = missing permission, 404, 409/422 for state/validation. Do not introduce a second error shape.
- Auth: `POST /api/auth/login` sets an HttpOnly SameSite=Strict cookie and returns a CSRF token; every non-GET request sends `X-CSRF-Token`. RBAC is server-side (6 roles, `security.py`).
- Demo users: analyst1/2, verifier1, supervisor1, approver1, admin, auditor1; password `NETRA_DEMO_PASSWORD`.

### 8.2 Existing REST surface (frontend contract, do not break)
Prefixes: `/api/auth` (login, me, logout); `/api` complaints (preview, import, imports, complaints, complaints/{id}, complaints/{id}/extract, ai/status, indicators); cases (investigations, cases, cases/{id}, compare, review, confirm-suspicious, propose-scam, verify-scam, reject-proposal, mark-safe, further-examination, reopen, remarks, review/reason-codes, evidence*, report*, notice, notices*); intel (dashboard, domains*, blacklist, payments, infrastructure, monitoring*, monitoring-alerts*, lab/*); `/api/admin` (users, connectors, weights, audit, demo/*). Interactive docs: `/api/docs`. Rule: additive changes only; breaking changes ship in the same PR as the `frontend/src/api.ts` / page update, announced to Yuvaa first.

### 8.3 Python seams
| Seam | Contract |
|---|---|
| Extraction → persistence | `extraction_service.run_extraction(db, complaint, actor, use_llm, ...)` writes `LLMExtraction` + `Indicator`; entities carry type, normalized value, exact `start/end` span, confidence. Narendaren owns the function, Shiv owns the models. |
| Scoring | `risk.compute(inds, alphas, floor_ctx) -> RiskResult` is pure: no DB, no network. Keep it that way. |
| Inspection | `inspector.inspect_url(url)`, `investigate`, all fetches through `ssrf.safe_fetch`. No other module may open sockets to indicator URLs. |
| Evidence | `evidence.store(...)`, `verify_capture`, `export_zip`; tables append-only (trigger); schema changes need Dinakaran sign-off. |
| Review | `review.*` enforces two-person rule (verifier ≠ proposer, ≥2 independent non-contextual evidence families). Narendaren's scores feed it, never bypass it. |

### 8.4 Database ownership
Shiv owns `models.py` and Alembic. One migration per PR that changes a model; others request schema changes in an issue/PR comment. `0001_initial_schema.py` is the baseline; new files are `0002_*`, `0003_*` in order (agree numbers in the PR to avoid two `0002`).

### 8.5 Environment variables (all `NETRA_` prefix, see `backend/app/config.py` and `.env.example`)
Existing: `SECRET_KEY`, `DEMO_PASSWORD`, `DB_PASSWORD`, `DATABASE_URL`, `EVIDENCE_DIR`, `COOKIE_SECURE`, `LLM_ENABLED`, `LLM_BASE_URL`, `LLM_MODEL`, `PUBLIC_LOOKUPS_ENABLED`, `MONITORING_ALLOW_PUBLIC`, `LAB_PORT`, `LAB_ENABLED`. A new variable is added to `config.py`, `.env.example` and `docs/setup.md` in the same PR; Dinakaran reviews.

## 9. Dependency map

```mermaid
flowchart LR
  Din[Dinakaran: CI, Docker, SSRF/evidence] --> Shiv
  Shiv[Shiv: API, schema] --> Yuvaa[Yuvaa: UI]
  Narendaren[Narendaren: extraction, risk] --> Shiv
  Shiv --> Narendaren
  Din --> Narendaren
```

First blockers: (1) merge this PR to restore `main`; (2) Dinakaran's CI (`T4-1`) so every other PR is checked; (3) Shiv's baseline test run (`T1-1`). Everything else can run in parallel.

## 10. Final integration checklist (lead's)
Merge in this order: Dinakaran (CI/infra) → Shiv (schema/API) → Narendaren (AI) → Yuvaa (UI) → docs. After each merge: `cd backend && pytest -q`; `cd frontend && npm test && npm run build`; run app on port 8000 then `node e2e/smoke.js`; then, once Docker exists on someone's machine, `docker compose config` and `docker compose up --build`. Record real output in the PR; do not claim a pass that was not executed.
