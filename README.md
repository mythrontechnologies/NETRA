# NETRA — Network Evidence, Threat Recognition & Analysis

*Evidence-led intelligence. Human-led decisions.*

NETRA is an investigation-support platform for cyber-crime complaint triage, built for the Tamil Nadu Police Cyber Crime Wing Hackathon 2026 (Stage 1 MVP). It imports complaints, extracts indicators (English and Tamil), inspects suspect websites in an isolated browser, scores investigation priority from evidence, and puts every decision in front of human officers. **All data in this repository is synthetic** (`.test` domains, fictional brands and people).

**What NETRA never does:** assume guilt, auto-block, auto-issue notices, set a final Scam/Safe status by itself, treat unknown information as safe, bypass CAPTCHA/login, submit forms or payments, or send complaint text to an external LLM.

> **Source document caveat.** The official Police problem-statement PDF was **not supplied**. Requirement traceability is therefore built from the team's blueprint (R01–R46) and is provisional. See [docs/traceability.md](docs/traceability.md). Nothing in this repo claims to quote the official PDF.

## Quick start (no Docker)
```bash
cd backend && python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt && playwright install chromium
cd ../frontend && npm ci && npm run build && cd ../backend
uvicorn app.main:app --port 8000        # migrations + demo users run on startup
# open http://127.0.0.1:8000  — login admin / netra-demo-2026, then Administration → "Reset and reseed synthetic demo"
```
Full instructions: [docs/setup.md](docs/setup.md). Docker Compose files exist but are **untested** (no Docker daemon was available).

## Documents
| Doc | Content |
|---|---|
| [architecture](docs/architecture.md) | components, data model, SSRF/inspection design, scoring |
| [setup](docs/setup.md) | install, config, local LLM, tests |
| [user guide](docs/user-guide.md) | roles, screens, workflow |
| [demo script](docs/demo-script.md) | 24-step walkthrough |
| [traceability](docs/traceability.md) | requirement mapping (provisional) |
| [status report](docs/status.md) | Implemented / Partial / Deferred with evidence, limitations, Stage 2 roadmap |

## Tests
`cd backend && pytest -q` (137 pass, 1 live-LLM test skipped unless `NETRA_TEST_LIVE_LLM=1`) · `cd frontend && npm test && npm run build` · `node e2e/smoke.js` against a running server (browser smoke of every screen).
