# Member 4: Dinakaran, Security, infrastructure and quality engineer

Area branch: `member-4/security-infra`. Read `ARCHITECTURE.md` (security/evidence and deployment diagrams) and `WORKFLOW.md` first. You also hold the CI gate and review rights on auth, SSRF, evidence and triggers (`CONTRIBUTING.md`).

## Ownership
`services/{ssrf,inspector,investigate,evidence,monitoring}.py`, `backend/app/lab/**`, `backend/Dockerfile`, `docker-compose.yml`, `.env.example`, `.gitignore`, `.github/**`, `tests/test_security.py`, `docs/{architecture,setup,status,traceability}.md`, `README.md`, `LICENSE`, `TEAM.md`, `CONTRIBUTING.md`.

## What already exists (verified in code)
- `ssrf.py`: `validate_url`, `fetch_hop`, `safe_fetch` (scheme/port allow-list, no credentials, private/loopback/link-local/metadata/obfuscated IPs refused, DNS pinning, per-hop redirect validation).
- `inspector.inspect_url`: disposable Chromium behind a dead proxy; sub-requests fulfilled through `safe_fetch`; non-GET aborted. Browser-level WebSocket control is **Partial** (only dead-proxy fail-closed).
- `evidence.py`: sha256 CAS, hash-chained custody events, manifests, ZIP export, append-only enforcement via SQLAlchemy hook and DB triggers.
- `monitoring.py` + scheduler thread in `main.py` (not Temporal).
- `lab/` synthetic `*.test` sites routed by Host header.
- `Dockerfile` and `docker-compose.yml` exist but were **never run**. No `.github/` folder, so there is no CI.
- 44 security tests in `test_security.py` (per `docs/status.md`; re-run to confirm).

## Tasks

### T4-1 CI workflow (P0, unblocks everyone)
File: `.github/workflows/ci.yml`. Mirrors the commands already in `CONTRIBUTING.md`; it does not run `e2e/smoke.js` or Docker. Python 3.12 is a version choice: check `backend/Dockerfile`'s base image and change it if the project targets another version.
```yaml
name: ci
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  backend:
    runs-on: ubuntu-latest
    defaults: { run: { working-directory: backend } }
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12", cache: pip, cache-dependency-path: backend/requirements-dev.txt }
      - run: pip install -r requirements-dev.txt
      - run: pytest -q
  frontend:
    runs-on: ubuntu-latest
    defaults: { run: { working-directory: frontend } }
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 20, cache: npm, cache-dependency-path: frontend/package-lock.json }
      - run: npm ci
      - run: npm test
      - run: npm run build
```
Then, in repo settings, turn on branch protection for `main` (require PR, require both jobs, require 1 approval). That is a GitHub setting you or master must change; document it in `docs/setup.md`.
Acceptance: workflow green on a PR, link pasted. If the backend job fails (e.g. Chromium-dependent tests), report the real error and fix or mark properly; never skip tests to get green.

### T4-2 Docker verification (P0)
```bash
cp .env.example .env            # set real secrets for anything non-local
docker compose config           # syntax check first
docker compose up --build       # then: docker compose exec ollama ollama pull qwen2.5:3b-instruct
curl -s localhost:8000/api/health
```
Known issues to fix and document: the app image runs as root (add a non-root `USER`, keep Chromium sandboxing in mind), no `HEALTHCHECK`, `netra` service has no healthcheck dependency for ollama, `latest` tag on ollama. Output: real logs, fixes, `docs/setup.md` updated. Acceptance: `/api/health` returns OK from the container, Postgres used (confirm via `NETRA_DATABASE_URL`). If you cannot run Docker, say so; do not mark Partial rows as Implemented.

### T4-3 SSRF red-team tests (P0)
Extend `tests/test_security.py` (read the existing 44 first; add only missing cases, with no duplicates). Cover at least: decimal/octal/hex IPv4 hosts, IPv6 loopback and IPv4-mapped IPv6, `169.254.169.254`, `localhost` aliases, userinfo in URL (`http://good@evil`), redirect to a private IP, redirect loop, DNS rebinding (resolver returning public then private; use the `resolver` injection point of `safe_fetch`), non-HTTP schemes (`file:`, `gopher:`, `ftp:`), port outside allow-list. Each test must call the real `ssrf` functions. Acceptance: tests pass, and any bypass found is fixed in `ssrf.py` in the same PR with Shiv/Narendaren informed. Report failures honestly.

### T4-4 Evidence integrity and browser-level checks (P1)
- Tests: tamper with a stored artefact file and with a custody row; `verify_artefact` and `verify_custody_chain` must detect both; update/delete on `EvidenceArtefact`/`CustodyEvent` must fail on SQLite and PostgreSQL (triggers; coordinate with Shiv, T1-4).
- Close the WebSocket gap or document precisely why it is acceptable: attempt `new WebSocket("ws://127.0.0.1/")` from a lab page and show the result.

### T4-5 Monitoring and logging (P1)
Structured request/audit logging (JSON lines to stdout) and a documented way to see scheduler health (`/api/health` should include the scheduler thread status if cheap). Do not log secrets, cookies or complaint text. Coordinate `main.py` edits with Shiv (Shiv owns the file; propose the change via a PR comment).

### T4-6 Security documentation (P2)
`docs/security.md`: threat model (SSRF, prompt injection, evidence tampering, auth abuse, malicious downloads), controls with the file that implements each, and what is not covered. Keep `docs/status.md` honest.

## Testing requirements
SSRF suite (T4-3), authentication security (existing + T1-2 lockout), input validation (upload limits, formula injection in exports), evidence integrity (T4-4), container security (non-root, no secrets in image, `docker compose config`), monitoring validation (scheduler runs, alert created on lab variant).

## Integration points
- Shiv: triggers/Postgres, `main.py` logging, `.env.example` for new variables.
- Narendaren: inspection results consumed via return values only.
- Yuvaa: CI runs Yuvaa's `npm test`/`npm run build`.

## Completion criteria
CI green on `main`; compose stack verified (or the gap stated); SSRF suite expanded with real results; `docs/security.md` merged.

## Progress questions (evidence required)
1. How does `safe_fetch` stop DNS rebinding, and which test proves it?
2. Which threats are not covered and why?
3. How does the inspector fail closed if the proxy setting is dropped?
4. How are evidence artefacts hashed, chained and verified?
5. Does `docker compose up` work on your machine? Paste logs.
6. Which security tests pass or fail right now?
7. Commit `1b3cceb` removed every file from `main` on 2026-12-28. What was the intent, and was it a mistake? (Asked in the review, not as blame; see ARCHITECTURE section 0.)
