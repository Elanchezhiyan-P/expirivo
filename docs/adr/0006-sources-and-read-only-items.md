# 6. Sources and read-only items

Status: accepted

## Decision

- Items carry a `source` (`ui`, `inventory`, `tls-probe`, `rdap`, `entra`, `api`) and an `external_id`, with a unique index on `(source, external_id)` where the id is not empty.
- A `Source` interface (`Name`, `Discover`) returns the items it found plus a `Keep` list of ids it could not look up this time. `SyncSource` matches by external id (so database ids and alert history survive), inserts, updates, and deletes items of that source that are neither found nor kept.
- A source that returns an error changes nothing: a typo in the inventory file or a Graph outage never deletes items.
- Items that are not `ui` are read-only in the UI (edit and delete are refused on the server, not just hidden), because the source would overwrite them.
- Sources that call remote services implement `Throttled`, and the scheduler runs them at most once per `MinInterval`. `check` forces all of them.
- TLS probe and RDAP targets are managed by administrators in the UI and live in one `targets` table with a `kind`. The TLS probe does not verify the chain, since its purpose is to read the date of whatever certificate is presented.
- All outbound connections to administrator-supplied hosts go through `netguard`, which refuses non-public addresses at connect time unless the operator sets `EXPIRIVO_ALLOW_PRIVATE_TARGETS`.

## Consequences

Failing targets keep stale items until they recover; the target list shows the last error. Inventory ids must stay stable to keep history.
