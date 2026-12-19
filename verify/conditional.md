# Delegations and parallel NFS

The [pinned inventory](pynfs.tsv) contains 13 delegation cases, 37 pNFS
cases and one flex layout stress case. **Only EID1b applies directly to
this GlideNFS profile.** It already runs in the [session error profile](suite.md).
The remaining 36 pNFS cases, 13 delegation cases and FFLG2 require
grants, roles or attributes that GlideNFS does not
provide. They earn no upstream passes. Revisit each applicable row if the
server starts granting delegations or advertising pNFS. This inventory
excludes DELEG4 and DELEG9, which already run without requiring a grant.

## What the independent client checks

Run the [paired conformance command](README.md#run-locally) with a fresh
fixture. Inspect both manifests and `conformance.wire` files under the
printed artifact directory. [declines.rs](../crates/verify/src/wire/conformance/declines.rs)
and [optional.rs](../crates/verify/src/wire/conformance/optional.rs)
check the following expectations for the AUTH_SYS fixtures.

| Probe | GlideNFS | Linux nfsd fixture |
| --- | --- | --- |
| EXCHANGE_ID without a hint, then a new owner requesting MDS | NON_PNFS only | MDS only |
| GETATTR on the directory and file | Omits layout attributes from supported and returned masks | Advertises and returns empty filesystem and file layout lists and a block size |
| OPEN with no preference | NONE | NONE |
| OPEN requesting READ, WRITE or ANY, also READ with signal, WRITE with push and ANY with both | NONE_EXT, NOT_SUPP_FTYPE | NONE_EXT, RESOURCE, no future signal |
| OPEN requesting NO_DELEG | NONE_EXT, NOT_WANTED | Same |
| OPEN requesting CANCEL | NONE_EXT, CANCELLED | NONE_EXT, NOT_WANTED |
| OPEN, GETFH, LAYOUTGET with current stateid, GETFH | NOTSUPP at LAYOUTGET | LAYOUTUNAVAILABLE at LAYOUTGET |

The session has no backchannel. [RFC 8881 §10.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-10.4)
leaves grants to the server. [§18.16.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.16.3)
specifies how a server supporting WANT reports a refusal. Linux's CANCEL
reason differs from the one defined for cancellation. These checks never
establish a pending want, so cancellation of an actual promise remains
unproved. The verifier rejects a grant, a mismatched reason, an unexpected
union arm or a promise to signal on this session.

[§13.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-13.1)
defines the roles. The [upstream helper](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/nfs4client.py#L317-L349)
requests MDS in standalone EXCHANGE_ID with an implementation ID and
requires MDS before creating a session. Our probe uses an uncached
SEQUENCE like EID1b, omits the implementation ID, checks the new client ID
differs and destroys it via the original session. The original client
performs all subsequent operations. See [§5.12](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.12)
for layout attributes and [§17](https://www.rfc-editor.org/rfc/rfc8881.html#section-17)
for conditional operation requirements.

Each of the nine OPEN variants and six [LAYOUTGET](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.43)
variants uses a new read/write OPEN on the existing `item`. The client
checks the OPEN reply, unchanged directory change value and exact filehandle.
It requests file, block and flex layouts in READ and RW modes. In each
failed compound only the first five results may appear, ending at LAYOUTGET.
A subsequent READ using the returned OPEN stateid must yield all 31 expected
bytes and EOF. CLOSE must succeed. This proves the effect of the earlier
OPEN survives the error for those requests. A refusal cannot show that
the server understood a layout body, resolved the current stateid or
can grant and reclaim state. [Other optional-operation checks](protocol.md#optional-operation-refusals)
cover standalone device, layout and delegation operations.

## Pinned cases

The following dispositions describe the individual case bodies at
`e315fb80532a0d304d5abc8b5cd2801c00a4fe4e`. All grant-dependent behavior
below remains unproved on the current fixtures. Linux can grant delegations
under other conditions. These observations apply to this session and export.

### Delegation required

See [st_delegation.py](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_delegation.py#L12-L443)
and [st_destroy_session.py](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_destroy_session.py#L52-L160).
DSESS9002 and DSESS9003 check only NONE before waiting for a recall. NONE_EXT
also means no grant, so a timeout after that reply cannot demonstrate a lost
recall.

| Case | What requires a grant |
| --- | --- |
| DELEG1 | Recall and return a read delegation when another client opens for writing |
| DELEG2 | Recall and return a write delegation when another client opens for reading |
| DELEG3 | Recall and return a delegation selected by the server |
| DELEG5 | Verify AUTH_SYS recall credentials |
| DELEG6 | Verify AUTH_NONE recall credentials |
| DELEG7 | Verify changed AUTH_SYS recall credentials after BACKCHANNEL_CTL |
| DELEG8 | Observe revocation, READ and TEST_STATEID errors, then FREE_STATEID clearing the recallable-state flag |
| DELEG23 | Allow the holder's own write OPEN, then recall for another writer |
| DELEG24 | A write holder reports unchanged attributes via CB_GETATTR |
| DELEG25 | A write holder reports changed size and change attribute via CB_GETATTR |
| DELEG26 | Read using delegation state after closing the OPEN state |
| DSESS9002 | Send a recall on a replacement session after destroying the first |
| DSESS9003 | Retry an unanswered recall on a replacement session |

DELEG24 and DELEG25 also require [OPEN_ARGUMENTS, attribute 86](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/xdrdef/nfs4.x#L4029)
before requesting the grant. That prerequisite falls outside the
[required](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.6) and
[recommended](https://www.rfc-editor.org/rfc/rfc8881.html#section-5.7) RFC 8881 attribute lists.

### Role, file and block cases

Sources are [st_exchange_id.py](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_exchange_id.py#L54-L69),
[st_current_stateid.py](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_current_stateid.py#L140-L157),
[st_block.py](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_block.py)
and [st_getdevicelist.py](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_getdevicelist.py).
See [RFC 5663](https://www.rfc-editor.org/rfc/rfc5663.html) for block layouts.

| Case | Applicability or missing prerequisite |
| --- | --- |
| EID1b | Applicable. A different owner requests DS within a session. The [traffic verifier](../crates/verify/src/suite/traffic.rs) checks the exact role and client separation. [Recorded result](results.md#create_session-channel-negotiation) |
| CSID7 | Successful file LAYOUTGET with current stateid following OPEN |
| BLOCK1 | Block layout stateid starts at one and advances through six more grants |
| BLOCK2 | Merge two block ranges and commit an extent |
| BLOCK3 | Commit an extent and repeat with an empty layout update |
| BLOCK4 | Commit two extents together |
| GETDLIST1 | MDS and fs_layout_type. An empty Linux list can finish without calling GETDEVICELIST |
| GETDINFO1 | Depends on GETDLIST1. Forces block type inside the loop. An empty list exercises no device lookup |
| GETLAYOUT1 | Obtain and decode a block read layout |
| GETLAYOUT100 | Requires a preexisting `server2fs1/dump.eth` and a block layout |
| LAYOUTCOMMIT1 | Commit a block extent after changing INVALID_DATA to READWRITE_DATA |
| LAYOUTRET1 | Depends on GETLAYOUT1. Return a block layout by file and layout stateid |
| LAYOUTRET2 | Depends on GETLAYOUT1. Return block layouts by filesystem |
| LAYOUTRET3 | Depends on GETLAYOUT1. Return all block layouts for a client |

### Flex layout required

[st_flex.py](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_flex.py)
uses the [RFC 8435](https://www.rfc-editor.org/rfc/rfc8435.html) flex files
layout. The error cases first require a successful layout grant, report a
device error via LAYOUTRETURN and then request another layout. The grant
and the device ID it supplies are absent on both exports.

| Case | What the test needs |
| --- | --- |
| FFST1 | Sequence a flex layout stateid over seven grants, return and close |
| FFLOR1 | Grant and return a read layout |
| FFLOOS | Accept an older stateid for LAYOUTGET, reject it for LAYOUTRETURN, accept the newest |
| FFGDI1 | Discover the mirror device ID and query it |
| FFLA1 | Compare READ and RW credentials for different user IDs and equal group IDs |
| FFLS1 | Report statistics for 20 files inside LAYOUTRETURN, without the v4.2 LAYOUTSTATS operation |
| FFLG2 | Stress group. Alternate RW and READ over 1,000 successful grants, check every sequence and return the layout |
| FFLOR100 | Run 100 iterations with an ACCESS report every tenth iteration |
| FFLORNXIOREAD | READ NXIO report and READ retry |
| FFLORNXIOWRITE | WRITE NXIO report and RW retry |
| FFLORSTALEREAD | READ STALE report and RW retry |
| FFLORSTALEWRITE | WRITE STALE report and RW retry |
| FFLORIOREAD | READ IO report and RW retry |
| FFLORIOWRITE | WRITE IO report and RW retry |
| FFLORSERVERFAULTREAD | READ SERVERFAULT report and RW retry |
| FFLORSERVERFAULTWRITE | WRITE SERVERFAULT report and RW retry |
| FFLORNOSPC | WRITE NOSPC report followed by a required successful READ grant |
| FFLORNOSPCWRITE | WRITE NOSPC report and RW retry |
| FFLORFBIG | WRITE FBIG report followed by a required successful RW grant |
| FFLORFBIGWRITE | WRITE FBIG report and RW retry |
| FFLORACCESSREAD | READ ACCESS report and RW retry |
| FFLORACCESSWRITE | WRITE ACCESS report and RW retry |
| FFLORDELAYREAD | READ DELAY report and RW retry |
| FFLORDELAYWRITE | WRITE DELAY report and RW retry |

## Run evidence

Paired capture `a318176624962f79` passed with candidate
`83f76bfcc27e35ae48bc275d2529f9434562fbee345c5bd6b376eaa61f0fc643`
and debug verifier
`1167b9d8aee64e0641f388165cc57c1a389c3a65b1df3ad203f028a87cb0af28`.
In earlier capture `2a2319fdae7183b4` Linux stopped on the cached MDS probe
with REP_TOO_BIG_TO_CACHE. The candidate did not run in that capture.
In the successful run the pinned pynfs XDR decoder independently
parsed both traces through pair 112. Pairs 65–67 covered the MDS hint,
client cleanup and directory attributes. Pairs 68–112 bound each of the
15 OPEN results to its subsequent READ and CLOSE by filehandle and stateid.
The uncached request tests role selection separately. Cached MDS exchange
on the two peers remains unproved. These are fixture observations, with no
production qualification or new upstream pass count.
