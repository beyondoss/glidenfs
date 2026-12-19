# Lock conflicts during client retirement

The [independent Rust case](../crates/verify/src/wire/conformance/lock_retirement.rs)
runs on the existing local fixtures during `conformance`.
Linux nfsd runs in a disposable guest. GlideNFS runs as the invoking user
against a fresh local tree. Run from the workspace root with a trusted
candidate executable and the [Linux fixture prerequisites](linux/README.md).

```sh
export TMPDIR=/dev/shm
cargo run --locked -p glidenfs-verify -- conformance "$CANDIDATE_BIN"
```

Inspect each side's `manifest`, `holder.wire`, `waiter.wire` and
`observer.wire` under the private directory printed by the verifier.

1. Two clients open the same `/v000/d000/data`. A WRITE_LT lock on the
   first 4096 bytes must exclude READW_LT. Check the conflicting owner,
   client ID, type and range under [RFC 8881 §18.10.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.10.3).
2. [DESTROY_CLIENTID](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.50.3)
   must return CLIENTID_BUSY. A fresh EXCHANGE_ID verifier for the holder's
   owner creates an unconfirmed replacement. The waiter must still get
   DENIED with the original conflict.
3. Race the waiter's next LOCK against the replacement's
   [CREATE_SESSION](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.4)
   on a third connection. Confirmation commits retirement. Require the
   two client RPC intervals to overlap. This measures concurrent calls
   at the client and cannot establish instruction ordering inside a server.
   A non-overlapping attempt fails as inconclusive.
4. Accept either a grant or the original conflict during this race.
   After a denial, the replacement checks with LOCKT that the range is
   clear before the waiter polls. The poll must acquire the lock. In both
   cases LOCKT must identify the waiter as the new holder, LOCKU must
   advance its lock stateid, and LOCKT must then find no conflict. Close
   the remaining open and destroy both live sessions and client IDs.

## What the pinned tests cover

**Neither pinned case earns a pass from this check.**
[DSESS9006](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_destroy_session.py#L194-L201)
calls only [new_client_session](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/nfs4client.py#L336-L340).
It never creates a lock conflict or tears down the holder in its body.

[CALLBACK1](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_callback.py#L12-L127)
needs a working backchannel, a server helper that demonstrably expires
only the waiter, and a holder that survives three 60-second renewal gaps.
The [ordinary Linux guest](linux/init) uses a 12-second lease. A 60-second
gap cannot reliably keep that holder active. GlideNFS's 90-second lease
permits these renewals, but the fixture lacks the targeted expiry helper.
The [default helper](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/environment.py#L231-L246)
reads a line from stdin. EOF can let it continue without evidence of expiry.
The standard 180-second driver deadline also runs out during the sleeps.

The pinned test warns if an expired waiter receives a notification. It
later requires one for a replacement waiter within ten seconds.
[§20.11.3–4](https://www.rfc-editor.org/rfc/rfc8881.html#section-20.11.3)
makes CB_NOTIFY_LOCK optional, even on an open with MAY_NOTIFY_LOCK.
[§9.6](https://www.rfc-editor.org/rfc/rfc8881.html#section-9.6) requires
clients to be prepared to poll. The Rust case exercises that polling path
on forechannels only. It does not test actual expiry, callback delivery,
or suppression of callbacks to an expired waiter.

## Local observations

The pinned `--case DSESS9006` run returned PASS on both peers. Both
case traces contain only EXCHANGE_ID, CREATE_SESSION and SEQUENCE with
RECLAIM_COMPLETE. The verifier rejects this as a lock conflict witness.

The pinned `--case CALLBACK1` run allows 300 seconds per peer and supplies
EOF at the manual expiry prompt. Both peers granted a WRITE_LT through
EOF, denied the first READW_LT, and saw three 60-second waits. Linux
reported a conflicting length of 2^63. GlideNFS reported 2^64 − 1.
Linux accepted both CLOSE calls and the test failed on the second.
GlideNFS returned BADSESSION at the second CLOSE compound, then accepted
the next CLOSE. Its test failed while waiting for CB_NOTIFY_LOCK.
Neither capture proves targeted expiry. The raw manual prompt is retained
before the upstream failure table. Both comparisons stay red.

Four paired runs with Linux 6.12.74+deb13+1-amd64 and GlideNFS SHA-256
`83f76bfcc27e35ae48bc275d2529f9434562fbee345c5bd6b376eaa61f0fc643`
met the finite-range assertions. All eight races had overlapping client
calls. In `8f32d35f9cb9b718` GlideNFS granted the raced LOCK. The other
seven observations acquired on the next poll. The other runs were
`26c9987e7321391f`, `0693111f8bc84c4e` and `20f66bb1da4fc51e`.

The earlier Linux capture `ffa0406d4042e532` **failed** an exact range
check. For an offset-zero request through EOF using length `2^64 − 1`,
Linux reported a conflicting length of `2^63`. That run stopped before
testing GlideNFS. The current finite-range check avoids any interpretation
of that endpoint. Agreement on the full EOF range used by CALLBACK1
remains unproven.
