# Progress tracker

Updated by the lead from evidence only (PR links, test output). Last updated 2026-12-28.

| Member | Responsibility | Status | Progress | Blockers |
|---|---|---|---|---|
| Shiv | Backend | NOT STARTED | 0% | `main` was emptied (commit `1b3cceb`); merge the restore PR first |
| Narendaren | AI and Processing | NOT STARTED | 0% | Same; needs Ollama model for T2-1 |
| Yuvaa | Frontend | NOT STARTED | 0% | Same; needs backend running on port 8000 |
| Dinakaran | Security and Infrastructure | NOT STARTED | 0% | Same; Docker needed for T4-2 |

Statuses: NOT STARTED, IN PROGRESS, BLOCKED, IN REVIEW, COMPLETED. A task is COMPLETED only when its acceptance criteria are met and shown (PR link plus real output).

## Task list
| ID | Owner | Task | Priority | Status |
|---|---|---|---|---|
| T0 | Master | Merge the restore + team-plan PR | P0 | IN REVIEW |
| T4-1 | Dinakaran | CI workflow + branch protection | P0 | NOT STARTED |
| T1-1 | Shiv | Baseline run + OpenAPI snapshot | P0 | NOT STARTED |
| T3-1 | Yuvaa | Run frontend, report broken screens | P0 | NOT STARTED |
| T2-1 / T2-2 | Narendaren | Real-model eval, golden set | P0 | NOT STARTED |
| T4-2 / T4-3 | Dinakaran | Docker verification, SSRF tests | P0 | NOT STARTED |
| T1-2..5, T2-3..4, T3-2..5, T4-4..6 | all | See member packs | P1-P2 | NOT STARTED |

## Integration status
Backend baseline re-run by lead on the restored tree: 136 passed, 1 skipped, 1 failed (missing `qrcode` dependency, task T1-1). Frontend and e2e not re-run. Backend + frontend together: author-reported only (Stage 1). Docker: never run. PostgreSQL: never run. Real LLM: never run. Nothing re-verified since the restore.

## Blockers and dependencies log
1. `main` emptied by `1b3cceb` (Dinakaran, 2026-12-28 20:24 IST). Resolution: this PR restores Stage 1. Open question for Dinakaran in the Dinakaran pack.
2. Member branches point at the old "Initial commit"; each member merges `origin/main` after this PR lands.
3. Official Police PDF (B(a)-B(p)) not supplied, so `docs/traceability.md` stays provisional.

## Review questions
Each pack (`01`..`04`) ends with the questions to ask that member. Do not accept "almost done": ask for the commit, PR, output or screenshot.

## Next action per member
- Shiv: T1-1 (run pytest, publish the OpenAPI snapshot).
- Narendaren: T2-1 and T2-2 (pull the model, run the real extraction, build the golden set).
- Yuvaa: T3-1 (run the UI, list broken screens at 375/768 px, fix `e2e/smoke.js` portability).
- Dinakaran: T4-1 first (CI), then T4-3; explain commit `1b3cceb`.
