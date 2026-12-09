# 4. CSRF and session cookies

Status: accepted

## Decision

- Cookies use the `__Host-` prefix with `Secure`, `HttpOnly` and `SameSite=Lax`. They are therefore only stored over HTTPS (or `http://localhost` in current browsers). This was a deliberate choice: the cookie is always `Secure`.
- CSRF uses a double-submit token. The token lives in an `HttpOnly` cookie and in every form (hidden field) and, for HTMX, in an `hx-headers` attribute on `<body>`. A request is accepted only if the submitted token equals the cookie. This covers unauthenticated forms (login, setup) uniformly.
- Defence in depth: `Sec-Fetch-Site` must be `same-origin` or `none`, and any `Origin` must match the request host.
- No inline scripts or styles are used, so the CSP is `script-src 'self'; style-src 'self'`. HTMX runs with `allowEval: false` and without injected indicator styles, and swaps 4xx and 5xx responses so validation errors can be shown inline.
- Server-side sessions store only a SHA-256 hash of the token. Disabling a user, resetting their password and logging out delete their sessions.

## Consequences

Plain `http://` deployments on non-localhost hosts cannot sign in; the README and `docs/reverse-proxy.md` explain how to terminate TLS.
