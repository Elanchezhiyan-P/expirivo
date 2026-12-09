# 3. Alert semantics

Status: accepted

## Decision

- Expiry is a calendar date. "Today" is computed in the configured time zone (UTC by default) and both dates are compared as UTC midnights, so daylight saving never changes the day count.
- An item that expires today has 0 days left and is still active. It is expired from the next day.
- Thresholds default to 30, 14, 7 and 1 days, editable in Settings and overridable per item. There is one more alert, the "expired" alert (threshold 0), sent on the first evaluation after expiry.
- Only the **tightest crossed** threshold is due. An item created with five days left sends the 7 day alert, not 30, 14 and 7.
- Delivery is recorded in `alerts` under a unique key `(item, threshold, expiry date, channel)`. Because the expiry date is part of the key, changing the date resets everything without extra code, and restarts cannot cause duplicates.
- A failed delivery is stored as `failed` and retried on the next evaluation; a `sent` row is never downgraded.
- Status buckets for the dashboard are fixed (expired, up to 7 days, up to 30 days, healthy) and independent of the thresholds.

## Consequences

If an alert for threshold 14 failed on every attempt and the item then crosses 7, the 14 alert is abandoned and the 7 alert is the one that is sent. This avoids stale messages.
