# Item sources

Items come from several places. Anything not created in the UI is **read-only** there, because another system is the source of truth, and it is replaced on each successful refresh.

| Source | Item `source` | Configured by | Refresh |
|---|---|---|---|
| Web UI | `ui` | Users | Never (edited by hand) |
| YAML inventory file | `inventory` | `EXPIRIVO_INVENTORY` | Every scheduler tick |
| TLS probe | `tls-probe` | Settings > TLS probes (admins) | About hourly |
| RDAP domains | `rdap` | Settings > Domains (admins) | About every 6 hours |
| Microsoft Entra ID | `entra` | Environment variables | About hourly |
| JSON API | `api` | API tokens | On each call |

`expirivo check` forces every source to refresh.

A source that fails (file invalid, endpoint down, Graph outage) leaves its existing items untouched, and the failure is logged and counted. For TLS probe and RDAP, a single failing target keeps that target's item; removing the target removes the item.

## YAML inventory

```yaml
items:
  - id: payments-cert            # stable key, required, unique
    name: Payments API certificate
    type: certificate            # certificate, domain, api_key, client_secret, ssh_key, license, subscription, contract, other
    owner: alice
    tags: [prod, payments]
    expires: 2027-03-01          # YYYY-MM-DD
    renewal_link: https://example.com/renew
    thresholds: [60, 30, 7]      # optional override
    notes: Metadata only. Never put secret values here.
```

The whole file is validated first. Any error rejects the file (the message lists every problem with the item number and id) and existing inventory items stay as they are. Items are matched by `id`, so renaming an item keeps its alert history; changing `expires` resets its alerts. Items removed from the file are removed from Expirivo.

## TLS probe

Connects to `host:port`, reads the leaf certificate's `NotAfter` date and creates a certificate item named `host:port certificate`. The chain is not verified on purpose: a self-signed, expired or mismatched certificate must still be reported. TLS 1.2 or newer is required of the server.

The probe makes outbound connections from the Expirivo server to hosts that administrators enter, so it is an SSRF surface. Private, loopback, link-local and metadata addresses are blocked unless `EXPIRIVO_ALLOW_PRIVATE_TARGETS=true`. See [security.md](security.md).

## RDAP domains

Finds the registry through the IANA bootstrap file (`https://data.iana.org/rdap/dns.json`, cached for 24 hours) and reads the `expiration` event of the domain. Some country-code registries do not publish RDAP or hide expiry dates; the target's result column shows the reason. Lookups only reach servers named by IANA, never addresses you type.

## Microsoft Entra ID

Lists app registrations through Microsoft Graph and creates one item per client secret (`client_secret`) and per certificate (`certificate`), with the first app owner as the owner, and a link to the app's credentials page.

Setup:

1. Register an application for Expirivo in your tenant and add a client secret to it.
2. Grant the **Microsoft Graph > Application permission `Application.Read.All`** and give admin consent.
3. Set these environment variables:

```sh
EXPIRIVO_ENTRA_TENANT_ID=<tenant GUID or domain>
EXPIRIVO_ENTRA_CLIENT_ID=<application (client) id>
EXPIRIVO_ENTRA_CLIENT_SECRET=<its secret>
```

Only metadata is read. Graph never returns existing secret values, and the credential `hint` field (the first characters of a secret) is ignored. Credentials that expired more than 7 days ago are not reported, since they are usually replaced leftovers; a credential that just expired still produces its one expired alert.

The Entra client secret is itself something that expires. Add it to Expirivo as an item.
