# Member 3: Yuvaa, Frontend engineer

Area branch: `member-3/frontend`. Read `ARCHITECTURE.md` and `WORKFLOW.md` first.

## Ownership
`frontend/**`, `e2e/**`, `docs/user-guide.md`, `docs/demo-script.md`.

## What already exists (verified in code)
React + TypeScript + Vite + Tailwind. 18 pages in `frontend/src/pages/` (Admin, Alerts, Blacklist, Cases, ComplaintDetail, Complaints, Dashboard, Domains, Evidence, ImportPage, Indicators, Infrastructure, Login, Monitoring, Notices, Payments, ReviewQueue, Workspace), shared components `components/ui.tsx`, API layer `api.ts` (`api<T>()`, `download()`, `ApiError`, CSRF header on non-GET), session in `auth.tsx`, language switch in `i18n.tsx` (en/ta, 24 lines: **nav and headings only**), vitest suite with 4 tests (`__tests__/ui.test.tsx`), browser smoke `e2e/smoke.js` that loads all screens against a live server. No responsive-layout or accessibility audit has been done. (Stage 1 notes call it "22 screens"; count what you actually find and report it.)

## Tasks

### T3-1 Run it and report (P0)
```bash
git fetch origin && git checkout member-3/frontend && git merge origin/main
cd backend && python -m venv .venv && source .venv/bin/activate && pip install -r requirements-dev.txt
uvicorn app.main:app --port 8000        # port must be 8000: lab hosts resolve to NETRA_LAB_PORT
# new terminal
cd frontend && npm ci && npm test && npm run build
cd .. && node e2e/smoke.js
```
Login with `analyst1` / `netra-demo-2026`. Output: the real command output, plus a list of screens that break at 375 px and 768 px width (screenshots in the PR). Acceptance: list attached, no invented results.

### T3-2 Tamil coverage (P0)
- Problem: `i18n.tsx` only translates ~25 keys. Page bodies, buttons, table headers, errors and review reason labels are English.
- Plan: (1) grep user-visible English strings per page, (2) add keys to the `D` dictionary in `i18n.tsx`, (3) use `t("key")` in pages. Keep the existing `t` signature. Dynamic content (risk level names, status values coming from the API) must be mapped through a key, not translated by guesswork.
- Complete example of the pattern to extend (matches the current file):
```tsx
// frontend/src/i18n.tsx  (add keys inside D)
save:   { en: "Save",   ta: "சேமி" },
cancel: { en: "Cancel", ta: "ரத்து செய்" },
loading:{ en: "Loading…", ta: "ஏற்றுகிறது…" },
error:  { en: "Something went wrong", ta: "ஏதோ தவறு ஏற்பட்டது" },
retry:  { en: "Try again", ta: "மீண்டும் முயற்சிக்கவும்" },
```
  Tamil strings must be reviewed by a fluent speaker before merge (mark the PR "needs Tamil review"). Do not machine-translate legal or evidence terms without review.
- Tests: add vitest cases that render with `lang="ta"` (set `localStorage.setItem("netra-lang","ta")` before render) and assert a Tamil heading, and that every key in `D` has both `en` and `ta`.
- Acceptance: all 18 pages show Tamil for chrome text; the key-completeness test passes.

### T3-3 Loading and error handling (P1)
- Goal: every page that calls `api()` shows a loading state and a readable error from `ApiError.detail`, and 401 sends the user to login.
- Shared helpers already exist in `frontend/src/components/ui.tsx`: `useLoad`, `ErrorBox`, `Spinner`. Do not add a second hook. First audit which of the 18 pages use them and which swallow errors (`grep -n catch frontend/src/pages/*.tsx`), then fix the gaps. Add one new file, `frontend/src/components/ErrorBoundary.tsx` (class component wrapping routes in `App.tsx`), and handle 401 centrally in `api.ts`/`auth.tsx` so an expired session returns to login. Read `App.tsx` and `auth.tsx` first; do not rewrite pages that already handle errors.
- Tests: vitest with a mocked `fetch` returning 500 and 401.

### T3-4 Responsive layout (P1)
- Fix the breakpoints listed in T3-1 using Tailwind responsive classes (`sm:`, `md:`, `lg:`) only; no new CSS framework. Tables get horizontal scroll containers. Acceptance: before/after screenshots at 375, 768, 1280 px.

### T3-5 E2E smoke extension (P2)
- Known portability bug: `e2e/smoke.js` reads `/opt/pw-browsers` unconditionally (line 5), so it fails on Windows/macOS even when `NETRA_CHROMIUM_PATH` is set. First fix: only scan that folder when `NETRA_CHROMIUM_PATH` is unset, otherwise let Playwright use its own browser (`npx playwright install chromium`).
- Extend `e2e/smoke.js` (same runner and style as today) with: login as `analyst1`, open Complaints, switch to Tamil and confirm a Tamil heading, open one case Workspace. Acceptance: script exits 0 against a live server; paste output.

## Testing requirements
Component tests (vitest + Testing Library as already used), API integration tests with mocked `fetch`, Tamil tests (T3-2), responsive screenshots (T3-4), E2E smoke (T3-5).

## Integration points
- Shiv: API contract snapshot `docs/team/openapi-snapshot.json` (Shiv's T1-1) and the `X-Total-Count` header (Shiv's T1-3). Ask Shiv before assuming a field.
- Narendaren: score/evidence field names appear in `Workspace.tsx` and `ComplaintDetail.tsx`; ask Narendaren which fields are stable.
- Dinakaran: CI will run `npm test && npm run build`; keep both green. Evidence is served as inert text with a sandbox CSP; never render evidence as HTML (no `dangerouslySetInnerHTML`).

## Completion criteria
T3-1 to T3-5 merged, each PR with real command output; Tamil review sign-off recorded in the PR.

## Progress questions (answer with screenshots/test output)
1. Which pages have you opened against the live backend and which fail?
2. How do pages share state and where is the user/session kept?
3. How does `api.ts` attach CSRF and what happens on 401/403/500 today?
4. How many keys exist in `i18n.tsx`, and which pages are still English?
5. Which breakpoints break and what is your fix?
6. What does `e2e/smoke.js` actually assert?
