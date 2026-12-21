# Code-quality lane

## Q-2 (refuted) grace `grant` without a recovery store answers GRACE before RECLAIM_COMPLETE

RFC 8881 §18.51.3: "If non-reclaim locking operations are done before the
RECLAIM_COMPLETE, an NFS4ERR_GRACE error will be returned." The rule binds a
client that has just established its client ID whether or not the server keeps
a recovery store, so `Wait` -> GRACE is right. The comment now says so, the
kernel's positional bools became `Standing` + `Request`, and
`open_claim_types_follow_18_16_3` (`nfs/tests/volume/open.rs`) pins the rule.

## Q-10 (open) EXCHANGE_ID scans every client under the registry lock, and confirmed clients have no cap

`session::exchange_cost::exchange_cost` (release build, E2B, n=60 new-owner
EXCHANGE_IDs per row, one registry, `Registry::exchange` alone):

| clients | unconfirmed | p50 | p95 |
|---------|-------------|-----|-----|
| 1,000 | 1,000 | 4.0 us | 9.9 us |
| 1,024 | 1,024 (eviction scan every call) | 4.1 us | 6.6 us |
| 10,000 | 1,024 | 121 us | 215 us |
| 10,000 | 0 | 82 us | 158 us |

Unconfirmed records are capped at `PENDING_CLIENTS` (1024, oldest evicted).
Confirmed records are not capped. This entry used to say they were, because a
confirmed record needs a session and sessions are capped. That is wrong:
DESTROY_SESSION removes the session and leaves the record until its lease ends.
A test that repeats EXCHANGE_ID, CREATE_SESSION and DESTROY_SESSION with new
owners left 4,096 records with no session, so one client can grow the table and
slow every request of its export. Open until the table is bounded per principal.
