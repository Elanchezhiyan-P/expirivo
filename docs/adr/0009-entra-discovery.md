# 9. Entra ID discovery

Status: accepted

## Decision

- Talk to Microsoft Graph directly with the standard library (client credentials grant, `GET /v1.0/applications` with `$select` and `$expand=owners`, `@odata.nextLink` paging) instead of adding the Microsoft SDKs, which are large and would work against the small binary goal.
- App registrations (not service principals) hold the credentials, so applications are listed. Each client secret becomes a `client_secret` item and each certificate a `certificate` item, keyed `entra:<application object id>:<key id>`.
- Required permission: `Application.Read.All` (application permission, admin consent). The client secret comes from the environment.
- The token is only ever sent to the configured Graph host; a `nextLink` pointing elsewhere is refused. Throttling (429 and 503) is retried up to three times honouring `Retry-After`, capped at 30 seconds.
- The credential `hint` field is never read, so not even secret prefixes enter the database.
- **Judgement call:** credentials that expired more than 7 days ago are not reported. App registrations accumulate old replaced secrets, and reporting all of them would produce an expired alert for each. A credential that just expired still produces its single expired alert. The window is the constant `entra.ExpiredGrace`; make it configurable if real tenants need a different value.

## Consequences

Tested against a mock of Graph only, not a live tenant. Verify with a real tenant before relying on it.
