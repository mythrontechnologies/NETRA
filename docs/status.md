# Implementation status (honest)

Verification basis: backend `pytest` 137 passed / 1 skipped; frontend `vitest` 4 passed and `npm run build` clean; browser smoke (`e2e/smoke.js`) loaded all screens against a live server with no page errors (only expected pre-login 401s). No benchmark or accuracy figure is claimed anywhere.

| Feature | Status | Evidence |
|---|---|---|
| Complaint import (XLSX/CSV, dedupe, limits) | Implemented | test_import (13) |
| Deterministic extraction incl. Tamil digits, exact spans | Implemented | test_extraction |
| Local-LLM extraction layer (schema, local-only endpoint, validation, injection flags) | Partial | mocked tests only; no real model run; Tamil quality unmeasured |
| Domain / blacklist status model, history | Implemented | test_workflow |
| External enrichment (WHOIS/RDAP/DNS/TLS) | Partial | only labelled synthetic lab fixtures; public lookups off by default and untested |
| Safe inspection (SSRF/DNS-pinning, redirects, downloads, rate-limit, CAPTCHA/login recorded) | Implemented | test_security, manual lab runs |
| Browser-level WebSocket control | Partial | only dead-proxy fail-closed |
| Payment extraction, 16 red flags, gateway indicator, QR decode | Implemented | tests; QR via zxing only, **no OCR** |
| Risk engine (5 dimensions, floors, tiers, NOT ASSESSED) | Implemented | test_risk (16) incl. blueprint example; weights uncalibrated |
| Classification (website type / fraud label, weak vs proposed) | Implemented | test_workflow |
| Correlation, clone comparison | Implemented | test_workflow |
| Human review, two-person verification, reason codes | Implemented | test_workflow |
| Evidence CAS, hashes, manifest, hash-chained custody, ZIP export | Implemented | test_security |
| Reports PDF/DOCX/CSV/XLSX, notice draft + approval | Implemented | test_workflow; notice wording is a draft template, not legally reviewed |
| C9-Lite monitoring + change alerts + lab variant demo | Implemented | test_workflow; scheduler is a DB-backed thread, **not Temporal** |
| Auth, RBAC, CSRF, lockout, audit | Implemented | test_security (44) |
| UI: all screens, evidence-first workspace | Implemented | build + browser smoke; limited vitest coverage |
| Tamil UI | Partial | nav/headings only |
| Docker / Compose | Partial | files written, **never run** (no daemon); Docker on Postgres untested |
| Institutional connectors (NCRP, bank, I4C, DoT) | Deferred | disabled; cannot be enabled without authorisation ref, and no implementation exists |
| C12 phishing-kit / JS / APK deep analysis | Deferred | Stage 2 design only |
| CT-log discovery, certificate replay, proactive discovery | Deferred | Stage 2 |
| OCR of payment images | Deferred | |
| Calibration / benchmark of weights and classifiers | Deferred | needs labelled data |
| Official-PDF requirement verification | Not possible | PDF not supplied |

## Known limitations
Synthetic data only; single-node; login lockout is database-backed; no Temporal; real LLM unexercised; backend tests run on PostgreSQL 16 outside Docker; screenshots/QR only for lab-style pages tested; scoring weights are expert priors.

## Stage 2 roadmap
Verify (a)–(p) against the official PDF; benchmark and calibrate with labelled data; C12 (sandboxed kit/APK/JS analysis behind a separate interface with no write access to cases); CT-feed discovery; OCR; Temporal or equivalent for durable scheduling; authorised institutional connectors with legal sign-off; Tamil UI completion and Tamil NER evaluation; Docker/Postgres hardening and load tests.
