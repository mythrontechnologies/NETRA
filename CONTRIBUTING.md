# Contributing to NETRA

See [TEAM.md](TEAM.md) for who owns what.

## Branches
- `main` is protected in practice: never push to it directly.
- Each member has a long-lived area branch: `member-1/backend-core`, `member-2/ai-scoring`, `member-3/frontend`, `member-4/security-infra`. Keep it up to date with `main` (`git fetch origin && git merge origin/main`).
- For each task, branch from your area branch (or `main`) as `<area>/<short-topic>`, e.g. `member-2/ai-scoring-tamil-ner-eval` (a dash, not a second slash: git cannot hold `member-2/ai-scoring` and `member-2/ai-scoring/x` as refs at once), and open the PR into `main`. The area branch is where you integrate and test your own work; it is merged to `main` through PRs, not pushed.

## Workflow
1. `git fetch origin && git checkout member-N/<area>`; merge latest `main`.
2. Make small, focused commits inside your owned folders.
3. Run the checks for what you touched (below).
4. Open a PR into `main` with a short description, the area, and any seam (see TEAM.md) you changed.
5. Merge after review (below). Delete topic branches after merge; area branches stay.

## Review rules
- Every PR needs at least one approval from a member other than the author.
- A PR touching another member's folders, or any seam in TEAM.md, needs approval from that folder's owner.
- Changes to `ssrf.py`, `evidence.py`, auth/RBAC (`security.py`, `api/deps.py`) or DB triggers need member 4's approval.
- Checks must pass; do not skip or disable tests to get green.
- Prefer squash merge. Never force-push `main` or someone else's branch.

## Suggested CODEOWNERS
Once GitHub handles are known, add `.github/CODEOWNERS` so reviews are requested automatically:
```
/backend/app/extraction/        @member2
/backend/app/services/risk.py   @member2
/frontend/                      @member3
/e2e/                           @member3
/backend/app/services/ssrf.py   @member4
/backend/app/services/evidence.py @member4
/backend/app/lab/               @member4
/docs/                          @member4
*                               @member1
```

## Checks
- Backend: `cd backend && pytest -q`
- Frontend: `cd frontend && npm test && npm run build`
- Smoke: run the app on port 8000, then `node e2e/smoke.js`
See `docs/setup.md` for setup and demo users.

## Conventions
- Match existing style; no new dependencies without noting them in the PR.
- Never commit secrets; use `.env.example` for new settings.
- Update `docs/status.md` if you change what is Implemented / Partial / Deferred.
