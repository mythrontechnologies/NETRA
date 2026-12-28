# NETRA security notes
Draft from a code review report (28 Dec 2026). Verify against the code.

## Controls
- SSRF: scheme/port allow-lists, private and metadata IPs refused, DNS pinning, redirects re-validated.
- Inspector: disposable Chromium behind a dead proxy; non-GET requests aborted.
- Evidence: SHA-256 storage, hash-chained custody, append-only tables.
- Auth: scrypt, server-side sessions, HttpOnly SameSite=Strict cookie, CSRF header.

## Known gaps
- Login lockout is in memory only.
- Docker and PostgreSQL never run.
- Container runs as root, no health check, Ollama uses the latest tag.
- WebSocket control only partly covered.
