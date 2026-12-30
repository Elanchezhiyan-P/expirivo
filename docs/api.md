# JSON API

A small JSON API for external integrations (dashboards, CI pipelines, inventory tools). The web UI does not use it.

## Authentication

Create a token in **Settings > API tokens** (administrators only). The secret (`exp_` followed by 43 characters) is shown once; only its SHA-256 hash is stored. Send it as a bearer token:

```sh
curl -H "Authorization: Bearer exp_..." https://expirivo.example.com/api/v1/summary
```

- **read** tokens can call the GET endpoints.
- **write** tokens can also create, update and delete items **that were created through the API**. They cannot touch UI, inventory or discovered items.
- Browser cookies are never accepted by `/api/`, and CSRF tokens do not apply.
- Twenty failed authentication attempts per minute per client address lock that address out (HTTP 429, `Retry-After`).
- Revoke a token any time in the same page.

Errors are JSON: `{"error": "message"}` with a suitable status (400, 401, 403, 404, 422, 429).

## Endpoints

### `GET /api/v1/summary`

```json
{"date":"2026-06-15","total":12,"expired":1,"due7":2,"due30":3,"healthy":6}
```

### `GET /api/v1/items`

Query parameters: `q` (search name, owner, notes), `type`, `tag`, `owner`, `status` (`expired`, `due7`, `due30`, `healthy`), `sort` (`expiry`, `-expiry`, `name`, `-name`), `page` (default 1), `per_page` (default 50, maximum 100).

```json
{"items":[{"id":3,"name":"api.example.com certificate","type":"certificate","owner":"ops",
"tags":["prod"],"expires_on":"2026-07-01","days_left":16,"status":"due30","source":"tls-probe",
"external_id":"api.example.com:443","notes":"","renewal_link":"","thresholds":[],
"created_at":"2026-06-01T08:00:00Z","updated_at":"2026-06-15T09:00:00Z"}],
"total":12,"page":1,"per_page":50}
```

`thresholds` lists the per-item override; an empty list means the defaults apply. `days_left` is negative once expired. An item that expires today has `days_left` 0 and is still active.

### `GET /api/v1/items/{id}`

One item, same shape as above. 404 when it does not exist.

### `PUT /api/v1/items/{external_id}` (write)

Creates or updates, idempotently, the API-managed item with this external id (1-100 characters from `A-Z a-z 0-9 . _ : -`). Returns 201 when created, 200 when updated.

```sh
curl -X PUT -H "Authorization: Bearer exp_..." -H "Content-Type: application/json" \
  https://expirivo.example.com/api/v1/items/payments-key \
  -d '{"name":"Payments API key","type":"api_key","owner":"ops","tags":["prod"],
       "expires_on":"2027-03-01","renewal_link":"https://vault.example.com/rotate","thresholds":[60,14,3]}'
```

Fields: `name` and `type` and `expires_on` (YYYY-MM-DD) are required; `owner`, `tags`, `notes`, `renewal_link`, `thresholds` are optional. Types: `certificate`, `domain`, `api_key`, `client_secret`, `ssh_key`, `license`, `subscription`, `contract`, `other`. Unknown fields are rejected, and the body is limited to 64 KiB. Changing `expires_on` resets that item's alerts, exactly like editing it in the UI.

Never put secret values in any field. Expirivo tracks metadata only.

### `DELETE /api/v1/items/{external_id}` (write)

Deletes an API-managed item. 204 on success, 404 if there is no API-managed item with that id.
