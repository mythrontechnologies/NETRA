# Architecture

```
React/TS UI ──/api──▶ FastAPI ─▶ services ─▶ SQLAlchemy ─▶ SQLite | PostgreSQL
                         │            ├─ extraction (deterministic ▶ local LLM ▶ validation)
                         │            ├─ ssrf.safe_fetch ◀── inspector (disposable Chromium)
                         │            ├─ risk / payments / classify (pure, unit-tested)
                         │            ├─ evidence (SHA-256 CAS, hash-chained custody)
                         │            └─ monitoring (DB-backed scheduler thread)
                         └─ lab: synthetic *.test sites (Host-header routing)
```

## Key decisions
- **Evidence first.** Every score contribution stores its evidence id, tier, original and effective weight, detector confidence and reason. The UI shows evidence before the recommendation.
- **Unknown ≠ safe.** Dimensions with no evaluable check are `NOT ASSESSED` and excluded; if the website dimension is unassessed and the score is under 30 the level is `INCONCLUSIVE`, never Low.
- **Scoring** (expert priors, uncalibrated): `S_d = 100[1−Π(1−w·x)]`; `P = 100[1−Π(1−α_d·S_d/100)]`, α = domain .5, website .8, payment .7, infrastructure .4, intelligence .9. Levels: Low <30, Medium 30–59, High 60–79, Critical ≥80. Floors: bank/government impersonation with credential or payment form → 80; payment ID in ≥3 complaints or digital-arrest/legal-threat → 70. Weak indicators count at half weight until an independent evidence family corroborates; contextual indicators never raise criticality; the same (family, observation) is never counted twice. The blueprint worked example is a unit test.
- **Inspection safety.** Stage 1 pre-flight `safe_fetch` (scheme/port allow-list, no credentials, private/loopback/link-local/metadata/obfuscated IPs refused, DNS pinned, every redirect hop re-validated, loop/limit checks, downloads quarantined by hash only). Stage 2 renders the *final* URL in a disposable Chromium started with a dead proxy (fail-closed); every sub-request is fulfilled through `safe_fetch`, non-GET is aborted. This design replaced an earlier one after testing showed browser-followed redirects bypassed Playwright routing.
- **Human review.** Propose→verify two-person rule (verifier ≠ proposer, L2 permission, ≥2 independent non-contextual evidence families); reason codes mandatory; notices are drafts, approved by a DIG role that is not the drafter, never transmitted.
- **Integrity.** Audit and custody tables are append-only (DB triggers) and hash-chained; evidence served as inert text with sandbox CSP.
- **Auth.** scrypt hashes, server-side hashed sessions, HttpOnly SameSite=Strict cookie, CSRF header, login lockout, server-side RBAC (6 roles).
- **Scheduler.** Temporal is *not* used. A DB-backed scheduler thread runs due monitoring jobs; this is the documented equivalent for Stage 1.
- **Domain vs blacklist states** are separate DB-CHECK-constrained vocabularies (6 and 5 states). "Not Found" requires at least one enabled source searched; otherwise "Unknown".
- Spreadsheet exports neutralise formula injection.
