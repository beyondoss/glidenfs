# OPEN decisions with a backchannel

The [paired wire case](../crates/verify/src/wire/conformance/delegation.rs)
uses two NFSv4.1 clients on separate connections to the same disposable
export. Run from the workspace root with the [Linux prerequisites](linux/README.md)
and a trusted local GlideNFS executable.

```sh
export TMPDIR=/dev/shm
cargo run --locked -p glidenfs-verify -- conformance "$CANDIDATE_BIN"
```

Keep both manifests and the `delegation-holder.wire` and
`delegation-peer.wire` files in the printed capture directory. The holder
trace includes RPC calls in both directions. Session IDs, stateids and
filehandles are compared within each fixture.

## Two distinct conflicts

A reader asks for no delegation and denies writes on `/v000/d000/item`.
The second client's read/write OPEN must stop at
[NFS4ERR_SHARE_DENIED](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16.3).
The first client must still read the original 31 bytes. After its CLOSE,
the identical peer OPEN must succeed.

The peer keeps that OPEN with no deny bits. The first client can now
open the same file, even though the existing writer conflicts with a
delegation. The verifier requests READ, WRITE and ANY, then repeats with
SIGNAL, PUSH and both flags respectively. Each successful ordinary OPEN
must return that same filehandle. The requester reads and closes each
OPEN. The peer verifies its existing state still works after each CLOSE.

[§10.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-10.4) leaves
delegation grants to the server. For servers supporting WANT, [§18.16.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16.3)
defines the extended refusal union. An ordinary OPEN and a delegation
grant are separate decisions.

## Paired result

In local capture `53d00e29394539b9`, both servers granted the backchannel
flag and reported clear callback status before and after the conflicts.
GlideNFS sent an AUTH_NONE CB_NULL. The verifier checked the entire call
and answered on the same TCP connection. [Linux 6.12 skips the NULL probe
on a v4.1 backchannel](https://github.com/torvalds/linux/blob/v6.12/fs/nfsd/nfs4callback.c#L1409-L1416).
Clear flags alone cannot establish that a recall works.

Both servers enforced the share denial, released it on CLOSE, and allowed
all six ordinary OPENs against the active writer. Each returned
OPEN_DELEGATE_NONE_EXT. The verifier checks `WND4_RESOURCE` with the
boolean false on Linux and `WND4_NOT_SUPP_FTYPE` on GlideNFS. These values
pin observed fixture behavior. The RFC permits other grant decisions.

## Independent checks of pinned tests

From the workspace root, give the script the [pinned pynfs checkout](suite.md)
and set `RUN` to the capture directory printed by the script for a replay.
The paired verdict intentionally exits nonzero while GlideNFS declines grants.

```sh
bash verify/pynfs.sh --case DELEG1 "$PYNFS_GIT_DIR" "$CANDIDATE_BIN"
target/debug/glidenfs-verify suite compare-probe DELEG1 "$RUN/linux" "$RUN/second"
```

The [traffic checker](../crates/verify/src/suite/traffic/delegations.rs)
replayed all 13 pairs in local batch `remaining.VHIgFLpU`. Both this batch
and the wire case used GlideNFS SHA-256
`a1c509cc1db76f97ec1970d036653d4d044497d44e246b93ec2bc91e32b40107`.
No pair passed. In particular, **GlideNFS recall, return and revocation
remain unproved**. The [conditional inventory](conditional.md) describes
the prerequisites.

| Pinned cases | Linux observations | GlideNFS observations |
| --- | --- | --- |
| DELEG1–3, 5–7, 23 | READ grant (WRITE for 2), peer OPEN on the same path, CB_SEQUENCE and CB_RECALL response on the holder session, DELEGRETURN with matching stateid and filehandle. In 23 the holder first opened for writing. | CREATE and retry both declined with NOT_SUPP_FTYPE. Same handle, OPEN state sequence advanced, no recall. |
| DELEG8 | Recall and eventual writer success. READ and TEST_STATEID report DELEG_REVOKED. FREE_STATEID clears the flag. | Both requests declined as above. |
| DELEG24–25 | OPEN_ARGUMENTS absent in GETATTR and supported bitmap. No CB_GETATTR. | Same. |
| DELEG26 | After CLOSE, READ with delegation state returned the written bytes and DELEGRETURN succeeded. | After WRITE and CLOSE the reopen declined a grant. |
| DSESS9002 | Recall on replacement session. PASS row followed by a cleanup DELAY warning. | No grant. Peer OPEN sent, no recall. |
| DSESS9003 | READ grant followed by a pynfs callback encoder error. Retry after replacement remains unproved. | No grant. Peer OPEN sent, no recall. |

Linux produced nine DELEG PASS rows. DELEG23 also printed debugging output
before the table, which invalidated strict table parsing in this run.
The trace shows the callback dispatch and the response pynfs built.
It omits the incoming callback arguments and RPC credentials, and the
asynchronous conflicting OPEN has no logged result. For DELEG5–7 the
independent checks cover the offered security parameters and DELEG7's
BACKCHANNEL_CTL change. Verification of actual recall credentials still
depends on the upstream test.
