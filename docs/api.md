# NETRA API

Full schema: `/api/docs` on a running server; snapshot in `docs/team/openapi-snapshot.json`.

## Authentication
1. `POST /api/auth/login` with `{"username", "password"}`. Sets the `netra_session` cookie (HttpOnly, SameSite=Strict) and returns `user`, `csrf_token` and `permissions`.
2. Every request other than GET/HEAD/OPTIONS must send `X-CSRF-Token: <csrf_token>`.
3. `GET /api/auth/me` returns the current session; `POST /api/auth/logout` ends it.

Five failed logins for one username within 10 minutes return `429`. The count is stored in the `login_attempts` table.

## Errors
Error bodies are `{"detail": ...}`. `401` not signed in or session expired, `403` bad CSRF token or missing permission, `404` not found, `413` request too large, `422` invalid input or a review rule was broken, `429` locked out.

## Pagination
`/api/complaints`, `/api/indicators`, `/api/domains` and `/api/evidence` accept `limit` and `offset` and return the `X-Total-Count` header (number of matching rows before paging). Response bodies are unchanged.

| Endpoint | Default limit | Maximum |
|---|---|---|
| `/api/complaints` | 25 | 100 |
| `/api/indicators` | 50 | 200 |
| `/api/domains` | 300 | 300 |
| `/api/evidence` | 100 | 500 |

`page`/`size` still work where they existed before (not on `/api/domains`). `limit`/`offset` take priority. Out-of-range values are clamped.

## Review workflow
All actions are `POST /api/cases/{cid}/...` with `reason_code` and `remarks`. Codes: `GET /api/review/reason-codes`. `OTHER_SEE_REMARKS` requires remarks.

| Action | Rule |
|---|---|
| `confirm-suspicious` | Status `Needs Attention` or `Safe` becomes `Suspicious` |
| `propose-scam` | Only for a `Suspicious` case; step becomes `PENDING_VERIFICATION` |
| `verify-scam` | A different officer from the proposer, and at least two independent evidence types; status becomes `Scam` |
| `reject-proposal` | A different officer from the proposer; step returns to `EVIDENCE_REVIEW` |
| `mark-safe` | Remarks required |
| `further-examination` | Step becomes `NEEDS_FURTHER_EXAMINATION` |
| `reopen` | Only for a `Scam` case; remarks required; returns to `Needs Attention` |

`POST /api/cases/{cid}/review` records a decision on one finding, red flag, classification or indicator (`ACCEPT`, `REJECT`, `MODIFY`, `FURTHER_EXAMINATION`, `BENIGN_FALSE_POSITIVE`).
