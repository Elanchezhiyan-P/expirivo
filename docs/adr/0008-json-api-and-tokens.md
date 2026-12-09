# 8. JSON API and API tokens

Status: accepted

## Decision

- The API exists for external integrations. The UI never calls it. It lives under `/api/v1` and is served by a separate handler chain: no cookies, no sessions, no CSRF, bearer tokens only.
- Tokens are `exp_` plus 32 random bytes. Only the SHA-256 hash is stored, the secret is shown once, and comparison is constant time. Tokens have a scope: `read`, or `write`.
- Tokens are created and revoked by administrators in the UI.
- Write access is deliberately narrow: `PUT` and `DELETE /api/v1/items/{external_id}` create, update and delete only items with source `api`. This gives automation (a vault rotation job, a CI step) a safe idempotent way to register expiries without letting a leaked token modify anything a human or another source manages.
- Failed authentication is rate limited per client address, and valid tokens from a locked out address are refused too.
- Request bodies are limited to 64 KiB and unknown JSON fields are rejected.

## Consequences

No token expiry or per-token IP restrictions yet; revoke tokens that leak. A future version could add expiry, which fits naturally because Expirivo can track the token itself as an item.
