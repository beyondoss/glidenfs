# Code-quality lane

## Q-2 (refuted) grace `grant` without a recovery store answers GRACE before RECLAIM_COMPLETE

RFC 8881 §18.51.3: "If non-reclaim locking operations are done before the
RECLAIM_COMPLETE, an NFS4ERR_GRACE error will be returned." The rule binds a
client that has just established its client ID whether or not the server keeps
a recovery store, so `Wait` -> GRACE is right. The comment now says so, the
kernel's positional bools became `Standing` + `Request`, and
`without_recovery_a_new_request_waits_for_reclaim_complete` pins the rule.
