# Single sign-on (OpenID Connect)

Expirivo can sign users in through any OpenID Connect provider (Entra ID, Keycloak, Okta, Google, and so on). Local password login keeps working next to it.

## Configuration

```sh
EXPIRIVO_BASE_URL=https://expirivo.example.com           # required; used to build the redirect URL
EXPIRIVO_OIDC_ISSUER=https://login.example.com/realms/ops
EXPIRIVO_OIDC_CLIENT_ID=expirivo
EXPIRIVO_OIDC_CLIENT_SECRET=...                           # environment only
EXPIRIVO_OIDC_NAME="Company SSO"                          # button label (optional)
EXPIRIVO_OIDC_AUTO_CREATE=false                           # see below
```

Register this redirect URL at the provider: `https://expirivo.example.com/auth/oidc/callback`. The issuer must use https (plain http is accepted only for localhost). Discovery happens on first use, so an unreachable provider never stops Expirivo from starting.

## What is verified

The authorization code flow uses PKCE (S256), a random `state` bound to the browser by a cookie and valid for ten minutes and one use, and a `nonce`. The ID token signature, issuer, audience and expiry are checked by `go-oidc`, and the nonce is compared.

## Who may sign in

1. An identity (issuer and subject) already linked to a user signs in as that user. Disabled users are refused.
2. Otherwise, if the provider says the email is **verified** and exactly one local user has that email, the identity is linked to that user and they sign in. Unverified or ambiguous emails never link.
3. Otherwise, a new user (role `user`, no password) is created only when `EXPIRIVO_OIDC_AUTO_CREATE=true`. The default is to refuse and ask an administrator.

Rule 2 trusts the provider's email verification. Do not point Expirivo at a provider that lets people claim arbitrary verified emails. Administrators promote users to admin in Settings > Users.
