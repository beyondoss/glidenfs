# Client identity in NFSv4.1

**All 11 [cross-principal cases](pynfs.tsv) executed on both servers under
AUTH_SYS. Authenticated cross-principal behavior remains unproved.**
Linux passed all eleven. GlideNFS passed six, failed four and skipped
CSESS6 in the group. Running CSESS6 independently produced a fifth failure.
Both comparisons remain red.

## Reproduce the two observations

Use the [paired disposable guests](suite.md#live-comparison) and the
unmodified pinned tests. The group preserves the CSESS9 dependency.
The second command selects the driver's built-in [`--force` option](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/testserver.py#L94-L98)
only for the independent case. Preserve the private run directory from
each command as `group` and `single` respectively.

```sh
bash verify/pynfs.sh --identity "$src" "$CANDIDATE_BIN"
bash verify/pynfs.sh --case CSESS6 "$src" "$CANDIDATE_BIN"
target/debug/glidenfs-verify suite compare-identity "$group/linux" "$group/second"
target/debug/glidenfs-verify suite compare-probe CSESS6 "$single/linux" "$single/second"
```

Both pairs used Linux fixture
`508ec98a9c3eb91a9d3ab6d5231887c20d7279056a13720eeebd12a90c607c36`
and GlideNFS binary
`a1c509cc1db76f97ec1970d036653d4d044497d44e246b93ec2bc91e32b40107`.
Each pair had distinct loopback ports, a common private scratch name
and two zero driver exit codes. The tables and traces determine the result.

| Case | Linux | GlideNFS |
| --- | --- | --- |
| CSESS9 | CLID_INUSE | FAILURE. First CREATE_SESSION succeeded. |
| CSESS6 | Identical CLID_INUSE twice in each run | OMIT after CSESS9. Independent FAILURE. First CREATE_SESSION succeeded, so pynfs stopped before repeating it. |
| CSESS10 | Identical OK results | Identical OK results |
| EID5a, EID5c | Fresh pending ID | Fresh pending ID |
| EID5e | Fresh ID, old ID returned STALE_CLIENTID | FAILURE. Fresh ID, old ID still accepted. |
| EID5g | Fresh ID, destroyed session returned BADSESSION | FAILURE. Same confirmed ID, no SEQUENCE sent. |
| EID6a, EID6c | NOENT | NOENT |
| EID6e | PERM | NOT_SAME |
| EID6g | PERM | FAILURE. OK with same confirmed ID. |

The [checker](../crates/verify/src/suite/traffic/identity.rs) matches each
case to its owner and verifier, update flag, SP4_NONE, client ID and
confirmation flag, session and sequence relationships, and operation
and compound results. For repeated CREATE_SESSION it compares the complete
requests and responses. The trace starts at COMPOUND, above RPC credentials.
It cannot independently identify the caller.

Offline negative controls changed only private copies of the Linux traces.
The checker rejected all 71 group and 10 independent mutations. For each
test operation, remove its pair or change its result opcode. Also alter
the first applicable client ID, sequence, flag, session ID or slot.
Require an explicit Linux-side error because the candidate result is already
red. The Rust unit tests also cover mismatched owners, verifiers, protection
choices, statuses, confirmation bits and an omission relabeled as a pass.

## What the driver sends

The [pinned environment](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/environment.py#L118-L135)
uses one client and two RPC credentials. A comes from the selected flavor.
The [local runner](pynfs.sh) supplies AUTH_SYS UID/GID 1000/1000. B is
always AUTH_SYS with UID/GID 1111/37 and machine name `shampoo`. Choosing
Kerberos for A still leaves B on AUTH_SYS. [AUTH_SYS](https://www.rfc-editor.org/rfc/rfc5531.html#section-14)
carries assertions from the client. A different number or machine name
does not authenticate another person.

| Fixture | Client record identity | Effective filesystem identity |
| --- | --- | --- |
| GlideNFS AUTH_SYS | [RPC dispatch](../crates/glidenfs/src/rpc.rs) validates and discards the fields. The [client registry](../crates/glidenfs/src/session.rs) has one implicit identity per export. | The server process accesses the files. Both calls use the same OS identity. |
| Linux AUTH_SYS | Linux v6.12 compares the original [RPC credentials](https://github.com/torvalds/linux/blob/v6.12/fs/nfsd/nfs4state.c#L2410-L2423) during [exchange](https://github.com/torvalds/linux/blob/v6.12/fs/nfsd/nfs4state.c#L3372-L3425) and [first confirmation](https://github.com/torvalds/linux/blob/v6.12/fs/nfsd/nfs4state.c#L3636-L3665). A and B can therefore take different branches. | The [guest](linux/init) selects all_squash. [nfsd](https://github.com/torvalds/linux/blob/v6.12/fs/nfsd/auth.c#L32-L42) maps both to 1000/1000 for filesystem operations. |
| GlideNFS krb5i | The [acceptor](../crates/glidenfs/src/rpc/krb5i.rs) permits one Kerberos principal per listener. Each [export](../crates/glidenfs/src/server.rs) has its own registry. | [Two exports](kerberos.md) exercise independent grants. A different listener cannot supply a second principal to the first registry. |

A Linux AUTH_SYS run can demonstrate credential comparison on that kernel.
A GlideNFS AUTH_SYS run can demonstrate single-identity semantics. The
signed fixture can demonstrate admission and revocation of its one grant.
An RPC rejection before EXCHANGE_ID or CREATE_SESSION leaves the NFS
transition untested.

## Case dispositions

These tests use SP4_NONE. A creates a record using EXCHANGE_ID. B then
acts on the same owner string. A *pending* record has no successful first
CREATE_SESSION. A *confirmed* record has one. “Same” and “new” describe
the client verifier relative to A. The third column gives the strongest
single-identity check available today, based on the code, without awarding
a cross-principal pass.

[EXCHANGE_ID cases](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_exchange_id.py#L150-L428)
follow the numbered scenarios in [RFC 8881 §18.35.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.35.4).

| Case | Required observation with distinct principals | Single-identity check and limit |
| --- | --- | --- |
| EID5a | Pending, new verifier. Replace A with a fresh pending ID (4). | EID5b exercises the same replacement. |
| EID5c | Pending, same verifier. Replace A with a fresh pending ID (4). | EID5d exercises the same replacement. |
| EID5e | Confirmed, session destroyed, no remaining state, new verifier. Replace immediately. A's next CREATE_SESSION gets STALE_CLIENTID (3). | Same principal and new verifier is a restart (5). EID5f checks that replacement waits for confirmation. |
| EID5g | Confirmed, session destroyed, no remaining state, same verifier. Replace immediately (3). | Same principal can reuse its confirmed ID (2). The pinned BADSESSION check uses an already destroyed session. Also check the old client ID is stale before B confirms. |
| EID6a | Update pending record, new verifier. NOENT, A unchanged (7). | EID6b checks NOENT. Also confirm A afterward. |
| EID6c | Update pending record, same verifier. NOENT, A unchanged (7). | EID6d checks NOENT. Also confirm A afterward. |
| EID6e | Update confirmed record, new verifier. Pinned test accepts NOT_SAME or PERM. Preserve A and record which error occurred (8). | EID6f isolates NOT_SAME. This cannot prove principal comparison. |
| EID6g | Update confirmed record, same verifier. PERM, A unchanged (9). | Same principal can update successfully (6, EID6h). A successful update cannot prove refusal. |

For EID6e, scenario 8 permits any stored principal in its matching
pattern and specifies NOT_SAME. Scenario 9 describes a matching verifier
and specifies PERM. Linux v6.12 checks credentials first. Keep the pinned
verdict separate from this distinction. For EID6g the operation text
specifies PERM even though [§15.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.2)
and [§15.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.4)
omit EXCHANGE_ID from that error mapping. Use scenario 9 for this case and
report the table discrepancy.

[CREATE_SESSION cases](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_create_session.py#L164-L232)
exercise the per-client sequence described in [§18.36.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.3)
and [§18.36.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.4).

| Case | Required observation with distinct principals | Single-identity check and limit |
| --- | --- | --- |
| CSESS9 | B attempts first confirmation. CLID_INUSE, no session created. A retains its pending ID. | A's own confirmation can succeed. This never enters the wrong-principal branch. |
| CSESS6 | Depends on CSESS9. B repeats the failed confirmation with the same sequence. Both results must be identical CLID_INUSE after ignoring tags. | [Local rejection tests](../crates/glidenfs/src/session/lifecycle.rs) check error replay with channel limits. They cannot establish principal-sensitive rejection. |
| CSESS10 | A confirms. B uses the returned csr_sequence unchanged. The pinned test expects OK. Check the cached session ID and full CREATE_SESSION result independently. | CSESS5 covers ordinary replay. The repeated sequence in CSESS10 cannot show whether a new session may be created. |

## What to build and verify

1. **Separate authentication from filesystem mapping.** Pass an authorized
   caller from verified RPC processing into NFS dispatch. Carry the export
   grant, stable mechanism-qualified principal and effective user and groups.
   Keep AUTH_SYS confined to the trusted fixture. Recheck authorization on
   each call, including retries. A new security context for the same principal
   should preserve identity.
2. **Keep one registry for the export.** Look up matching owner records
   together so collisions remain visible. Record the establishing principal
   alongside the verifier. Compare it at exchange and first confirmation.
   Preserve the independent CREATE_SESSION reply cache. A rejected first
   confirmation consumes its sequence under §18.36.4 phases 2–3. Check A
   can confirm on the next sequence. After CSESS10 also test the next
   sequence with B and require a distinct working session under SP4_NONE.
   [§18.35.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.35.3)
   distinguishes negotiated state protection from ordinary confirmation.
3. **Use two authorized test principals on one disposable export** on
   GlideNFS and Linux nfsd. Use independent RPCSEC_GSS integrity contexts,
   matched filesystem policy and a common client address. Check both
   identities through independent server-side observations and repeat with
   their roles exchanged. Keep upstream AUTH_SYS results separate from any
   adapted driver or independent RPC client. Capture sanitized operation
   arguments, statuses, sequence and session relationships, confirmed flags
   and resulting state. Never include credential material in the evidence.
4. **Prove the effects.** After failed updates verify A's ID, session and
   state survive. Cover scenario 3 with a live lease and held OPEN and lock,
   requiring CLID_INUSE and preservation of the lock as observed by another
   client. Repeat after lease expiry and verify replacement and cleanup.
   Check the old and new client IDs directly after every replacement.
5. **Verify permissions, replay and recovery before enabling shared access.**
   Use distinct mapped users, owner-only files and a shared file. Compare
   ACCESS with actual READ and WRITE results. Without BIND_PRINC_STATEID,
   [§18.16.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16.4)
   requires checking I/O credentials independently of the opener.
   For a cached **SEQUENCE** retry, different effective users require
   [SEQ_FALSE_RETRY](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.1.3.1).
   That rule differs from standalone CREATE_SESSION sequencing.
   [Recovery](../crates/glidenfs/src/volume/recovery.rs) currently binds a
   signed export to one grant and [grace records](../crates/glidenfs/src/volume/grace.rs)
   use owner and verifier. Preserve principal separation across restart,
   recheck permissions on reclaim and verify revocation of one grant leaves
   the other functional.
