# Code-quality lane

## Q-2 (refuted) grace `grant` without a recovery store answers GRACE before RECLAIM_COMPLETE

RFC 8881 §18.51.3: "If non-reclaim locking operations are done before the
RECLAIM_COMPLETE, an NFS4ERR_GRACE error will be returned." The rule binds a
client that has just established its client ID whether or not the server keeps
a recovery store, so `Wait` -> GRACE is right. The comment now says so, the
kernel's positional bools became `Standing` + `Request`, and
`open_claim_types_follow_18_16_3` (`nfs/tests/volume/open.rs`) pins the rule.

## Q-10 (measured, no change) EXCHANGE_ID scans every client under the registry lock

`session::exchange_cost::exchange_cost` (release build, E2B, n=60 new-owner
EXCHANGE_IDs per row, one registry, `Registry::exchange` alone):

| clients | unconfirmed | p50 | p95 |
|---------|-------------|-----|-----|
| 1,000 | 1,000 | 4.0 us | 9.9 us |
| 1,024 | 1,024 (eviction scan every call) | 4.1 us | 6.6 us |
| 10,000 | 1,024 | 121 us | 215 us |
| 10,000 | 0 | 82 us | 158 us |

The table cannot reach 10,000. Unconfirmed records are capped at
`PENDING_CLIENTS` (1024, oldest evicted), and a confirmed record needs a
session, which `space::Space` caps at 2,048 per export. The reachable maximum
is about 3,100 clients; scaling the 10k rows linearly gives under 50 us at p95.
The threshold for an index (50 us at p95) is not met, so the scan stays.
Revisit if the session cap rises above ~4,000.
