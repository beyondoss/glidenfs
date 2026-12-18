# NFSv4.1 coverage and outstanding proofs

This is a source review of the trusted fixture. **Partial** means there is an implementation path with open obligations. **Absent** means there is no implementation for that behavior. **Conditional** means the obligation depends on a feature, role or negotiation. The [run log](results.md) records observations for specific builds. None of these labels establishes conformance.

## Reading the standard

Use [RFC 8881 §17](https://www.rfc-editor.org/rfc/rfc8881.html#section-17) for the [operation inventory](operations.tsv) and [RFC 5662](https://www.rfc-editor.org/rfc/rfc5662.html) for XDR. The printed tables have 38 required fore-channel operations, plus 12 optional, one recommended and five prohibited. The callback table is separate. Operation counts omit protocol rules and conditional obligations.

[RFC 8881 §1.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-1.1) carries forward the updates on [versioning](https://www.rfc-editor.org/rfc/rfc8178.html) and [pNFS layouts](https://www.rfc-editor.org/rfc/rfc8434.html) from RFC 5661. Check the [RFC Editor record](https://www.rfc-editor.org/info/rfc8881) and [errata](https://www.rfc-editor.org/errata/rfc8881) when refreshing this map. Apply verified corrections [7324](https://www.rfc-editor.org/errata/eid7324) for `FH4_VOLATILE_ANY` and [7386](https://www.rfc-editor.org/errata/eid7386) permitting standalone DESTROY_CLIENTID. Treat reports still marked “Reported” as unresolved.

## Partial paths and independent acceptance tests

Run each case against isolated candidate and Linux nfsd fixtures. Keep the exact requests, replies, negotiated limits, build identity and an independent observation of the effect. Record the RFC verdict separately from agreement with Linux. These are test obligations, including cases beyond the [current loop](README.md).

| Area | Gap to close | Falsifiable check |
| --- | --- | --- |
| [Client identity and sessions](../crates/glidenfs/src/session.rs) | One fixture identity. Local tests exercise both directions. Real principal transitions remain unproved. | [§§18.35–37](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.35.4) · Replace a pending ID. Change a confirmed verifier. The old session must work until successful confirmation, then return BADSESSION. Check old locks independently from another client. Retry CREATE_SESSION across standalone and sequenced forms and require the same result. |
| [Namespace and security discovery](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.14) | Upward traversal depends on pinned directories and exclusive control of the export. | Rename a directory across parents. LOOKUPP must reach the new parent and stop at the pseudoroot with NOENT. Check [SECINFO_NO_NAME](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.45) on both paths. PARENT requires a directory per [erratum 2299 on RFC 5661](https://www.rfc-editor.org/errata/eid2299). After success GETFH must return NOFILEHANDLE. |
| [Replay and size limits](../crates/glidenfs/src/nfs.rs) | [COMPOUND tests](../crates/glidenfs/src/nfs/tests.rs) check mutation boundaries, cached prefix replay and short reads. A second client witnesses RENAME before disconnect. Fresh connections replay both success and a cache size error. | [§2.10.6](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6) · Lose a cached RENAME reply, reconnect, retry and observe exactly one mutation. Repeat with a later oversized GETATTR. Preserve the successful prefix and cached error. Distinguish response and cache limits. On replay allow recomputation of SEQUENCE highest slot, target highest slot and status flags. |
| [Opens, locks and current state](../crates/glidenfs/src/volume.rs) | [Exclusive OPEN](../crates/glidenfs/src/volume/creation.rs) stores a verifier on the inode. Verify its survival after interruption. Exercise stateid sequence zero after an upgrade, lock ownership and special stateids. | [§16.2.3.1.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-16.2.3.1.2) · OPEN A, SAVEFH, switch to B, RESTOREFH, READ with current stateid. Require A's bytes. [§18.16](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16) · Retry exclusive create outside the original slot. A matching verifier must recover the creation and a different one must fail with EXIST. |
| [Stateid lifetime](../crates/glidenfs/src/volume/state.rs) | Exercise parallel OPEN upgrades and [downgrade](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.18) under conflicting reservations. | After upgrading, use [TEST_STATEID](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.48) without a filehandle on the previous, current and all-zero stateids. Expect OLD_STATEID, OK and BAD_STATEID in order and overall success. Verify that another client can acquire access only after the corresponding denial is dropped. |
| [Attributes](../crates/glidenfs/src/volume/attrs.rs) | The bitmap names the [14 required attributes](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.6). [Change](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.8.1.4) uses per-inode generations. Cross-restart stability and concurrency need more coverage. | Compare GETATTR and READDIR before and after each of two rapid same-size overwrites, with a direct read between them. Check each change transition. Request set-only bits on GETATTR and get-only bits on SETATTR and require [INVAL](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.5). |
| [VERIFY](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.31) and [NVERIFY](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.15) | Compare typed values, including bitmaps with redundant zero words. A successful predicate retains the current filehandle. | Use independently encoded size and mode. On equality expect OK and SAME respectively. Change one field and expect NOT_SAME and OK. Check invalid [mode bits](https://www.rfc-editor.org/rfc/rfc8881.html#section-6.2.4), rdattr_error and set-only attributes for INVAL, unsupported recommended attributes for ATTRNOTSUPP. Surround each predicate with visible effects. On error only the prefix may execute. |

[Uncached retries](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.1.3) retain NOTSUPP on prohibited v4.0 operations and OP_ILLEGAL for unknown operation numbers. The [operation tests](../crates/glidenfs/src/nfs/tests.rs) check original and retransmitted responses. Independent coverage of malformed and truncated argument streams remains incomplete.

## Directory continuation

[READDIR §18.23.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.23.3)
requires NOT_SAME when the directory verifier has gone stale. The
[local TCP test](README.md#full-slots-and-paginated-directories) checks
continuation after RENAME separately from BAD_COOKIE for reserved
cookies 1 and 2. The server validates ordinal cookies against the current
listing. The directory change counter is volatile. Concurrent mutations,
restart and migration need independent coverage.

## Connections and session lifetime

CREATE_SESSION caps the forechannel operation and slot counts at 16.
Available [replay space](../crates/glidenfs/src/session/space.rs) can
reduce the latter further. [§18.36.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.3)
requires preserving both client-offered backchannel counts. The server uses callback
slot zero for [slot recalls](README.md#returning-slots-under-pressure). The [capacity probe](README.md#replay-capacity)
checks a cached NOSPC when no full slot fits and separate client records
on the same export. [§18.36.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.4)
requires preserving the incumbent on failed replacement. Tests exercise
busy and undersized replacements, failed cleanup, and space returned on
the final drop of an expired session.

[Local COMPOUND tests](../crates/glidenfs/src/nfs/tests.rs) require a
connection associated with the target for both forms of DESTROY_SESSION
per [§18.37.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.37.3).
The fixture uses CONN_NOT_BOUND_TO_SESSION for a known unbound target,
consistent with the DSESS9001 expectation. A missing session returns
BADSESSION. Tests cover binding by an SP4_NONE SEQUENCE and its replay,
explicit binding in both directions, repeated binds, rejection of incompatible
direction changes and destruction of a backchannel target via a sibling
forechannel. For a new connection the server selects FORE for FORE_OR_BOTH
and BOTH for BACK_OR_BOTH under [§18.34.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.34.3).

## Lease and callback state

[Lease tracking](../crates/glidenfs/src/session/lease.rs) uses a monotonic clock shared by a client's sessions. [Lifecycle tests](../crates/glidenfs/src/session/lifecycle.rs) cross the deadline with two pending replies and exercise invalidation. The [lease profile](suite.md) tests expiry with a real clock. Still exercise live renewals during long operations, lost replies, repeated churn and reclaim after restart.

[BACKCHANNEL_CTL](../crates/glidenfs/src/session/callback.rs) stores one security choice and callback program per session. The fixture bounds the offer at 16 alternatives. An unknown RPCSEC_GSS handle returns NOENT. [§18.46.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.46.3) keeps CB_PATH_DOWN set on every SEQUENCE response until a callback path exists. This includes cached replies. The [live client](README.md#callback-probes) checks this across sessions and after disconnects.

For [CB_NULL](https://www.rfc-editor.org/rfc/rfc8881.html#section-19.1)
the server sends callback version 1. The prose in [§18.36.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.3)
says 4. Version 1 matches the [published XDR](https://www.rfc-editor.org/rfc/rfc5662.html#section-2),
[Linux nfsd](https://github.com/torvalds/linux/blob/v6.12/fs/nfsd/nfs4callback.c#L876-L890)
and pinned CSESS21. AUTH_NONE and AUTH_SYS are supported. A valid
[AUTH_SHORT verifier](https://www.rfc-editor.org/rfc/rfc5531.html#appendix-A)
can confirm AUTH_SYS, but the server never reuses the shorthand.

## Write stability

[§18.32.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.32.3)
allows a server to return stronger stability than requested. The server
returns FILE_SYNC when it cannot retain an independent error-tracking
descriptor for a nonempty unstable write. COMMIT covers the full file
even for a subrange. A [delayed writeback test](linux/README.md#delayed-writeback)
requires the error to survive a retry and a fresh COMMIT. The failing
export cannot issue fresh write successes under its current verifier.
A new instance generates a new verifier. [§18.3.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.3.3)
requires a change when uncommitted data might have been lost. Still verify
a client actually detects a restart, resends the data and recovers its
state with a durable backing store.

## Partial restart recovery

The [restart tests](restart.md) exercise saved handles, lost sessions,
[OPEN reclaim](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16),
LOCK reclaim, exclusion, early completion, grace expiry and repeated
server crashes. The default listener still rejects all reclaims.
The opt-in mode records eligible clients as described in
[§8.4.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.4.4).
Two Kerberos principals on separate exports have passed the independent
wire recovery test. Authenticated kernel recovery, exact claim validation, lost-reply races,
concurrent expiration, failures while publishing state, reboot profiles
against independent servers and recovery after actual backing-store
interruption remain open. Verify acknowledged data and metadata after
storage loss and unstable write retransmission on verifier change.

## Absent requirements

* **Callbacks.** Servers [must support a backchannel](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.3) even when a client declines it. The [pressure tests](README.md#returning-slots-under-pressure) exercise CB_COMPOUND, reconnect replay and [CB_RECALL_SLOT](https://www.rfc-editor.org/rfc/rfc8881.html#section-20.8.3). Test prolonged disconnection, protected RPCs and additional callback errors. The table labels CB_SEQUENCE optional, but [§20.9.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-20.9.3) requires it first and exactly once in every CB_COMPOUND. See also [verified erratum 6015 on RFC 5661](https://www.rfc-editor.org/errata/eid6015).
* **Full identity and authorization.** The [default fixture](../crates/glidenfs/src/rpc.rs) accepts AUTH_SYS with a fixed export identity and allows AUTH_NONE only for NULL. The [integrity fixture](kerberos.md) covers a subset of [RPCSEC_GSS and Kerberos](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.2.1.1.1.2.1) with one granted principal per export. A Linux client mounted with krb5i and GSS Proxy. Still exercise krb5 and krb5p, callback protection and multiple identities on the same export. Check ACCESS and actual reads and writes under the same permission model.

## Conditional behavior

* [SET_SSV](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.47) is required. SP4_NONE alone leaves the SSV mechanism absent. A sequenced SET_SSV on the current SP4_NONE session returns INVAL per [§18.47.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.47.3). The fixture lacks SSV negotiation, update and GSS support.
* Check the [EXCHANGE_ID role](https://www.rfc-editor.org/rfc/rfc8881.html#section-13.1) against actual layout support. The fixture has no pNFS layouts or delegations. A Linux role difference must remain visible. With a nonpersistent reply cache, [Table 18](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16) requires EXCLUSIVE4_1 and, on a non-pNFS server, EXCLUSIVE4 as well.
