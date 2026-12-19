# pNFS on exports without layouts

**No new upstream passes.** We ran the 36 layout and device cases plus
FFLG2 from the [conditional inventory](conditional.md) separately on each
AUTH_SYS fixture. EID1b already tests role negotiation in the session
profile. The [traffic checker](../crates/verify/src/suite/traffic/layouts.rs)
identifies the last operation reached even when the driver fails.

| Peer | Cases | Observation |
| --- | --- | --- |
| GlideNFS | All 37 | EXCHANGE_ID requested MDS and returned NON_PNFS. The pinned [session helper](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/nfs4client.py#L341-L350) calls undefined `fail` and raises NameError. No case CREATE_SESSION followed. All 37 driver rows failed. |
| Linux | GETDLIST1, GETDINFO1 | MDS. GETATTR returned an empty fs_layout_types list. Both driver rows passed without issuing GETDEVICELIST or GETDEVICEINFO. |
| Linux | GETLAYOUT1, GETLAYOUT100, LAYOUTCOMMIT1, LAYOUTRET1–3 | MDS. GETATTR returned the empty list and layout_blksize 1024. All six failed the block layout prerequisite before OPEN. |
| Linux | BLOCK1–4, CSID7 and 24 flex cases including FFLG2 | MDS. OPEN succeeded and the first LAYOUTGET returned LAYOUTUNAVAILABLE in all 29 cases. All 29 failed. |

The checker binds the MDS request to the selected case and compares the
peer's role flags. On Linux it checks the session client, SEQUENCE,
RECLAIM_COMPLETE and exact operation order through the stop. For the two
device cases it also checks immediate destruction of the matching session
and client. For LAYOUTGET it verifies the range, mode, type and either the
current stateid after OPEN or the filehandle and stateid returned by OPEN.
The source registry and traffic are local evidence. The driver logs decode
NFS arguments and results, without establishing RPC identity.

## Independent requests

[The Rust client](../crates/verify/src/wire/conformance/layouts.rs) sends
18 uncached compounds directly. [RFC 8881 §17](https://www.rfc-editor.org/rfc/rfc8881.html#section-17)
supports NOTSUPP for the unimplemented feature. Linux advertises an MDS
even though neither its file nor its filesystem offers layouts.

| Requests | GlideNFS | Linux nfsd |
| --- | --- | --- |
| 2 GETDEVICELIST from directory, block and flex, initial cookie | NOTSUPP | NOTSUPP |
| 4 GETDEVICEINFO with unknown zero device ID, block with directory and flex with file, then each without a current filehandle | NOTSUPP | NOENT |
| 10 LAYOUTGET on the open data file | NOTSUPP | LAYOUTUNAVAILABLE |
| 1 LAYOUTRETURN FSID using the directory | NOTSUPP | LAYOUTUNAVAILABLE |
| 1 LAYOUTRETURN ALL without a current filehandle | NOTSUPP | NOFILEHANDLE |

[§18.40.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.40.3)
defines unknown-device handling. GETDEVICELIST remains optional for pNFS.
[§18.43.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.43.3)
specifies LAYOUTUNAVAILABLE when the file and filesystem lack layouts.
[§18.44.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.44.3)
says an empty bulk return set alone causes no error and ALL does not
use the current filehandle. Linux's FSID result is outside the
[LAYOUTRETURN error list](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.2).
The ALL result also differs from the described filehandle behavior.
These two Linux observations are specific to the fixture.

All LAYOUTGETs start at zero with maxcount 65535. Block RW lengths and
minimums are 8192, 16384 and 4096 bytes, the last corresponding to four
fixture blocks. Block READ requests the maximum length with minimum 4096
using both the original OPEN sequence and zero, as in GETLAYOUT100.
[§8.2.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.2.2) permits
zero for the OPEN stateid. Flex RW requests 8192 bytes, then READ and RW
each request maximum length with minimums of 8192 and the pinned helper's
4196 bytes. The separate [current-stateid checks](conditional.md) combine
OPEN and LAYOUTGET. These requests reuse the seeded file. They never open
GETLAYOUT100's external debug path.

Each compound must end at the expected refusal before PUTROOTFH.
TEST_STATEID and READ verify that the OPEN remains valid, the first and last
blocks match the expected data, EOF is correct and GETATTR change is
unchanged. A refusal cannot establish argument interpretation, layout
grants, commits, returns of held layouts, device I/O, error reporting or
stress behavior.

## Reproduction

Use the [pinned source and environment](suite.md) and a trusted candidate.
For example, these commands run the independent client, exercise one
upstream case and recheck its saved pair. Set RUN to the printed pynfs
directory. The two upstream commands must report an unmet prerequisite.

```sh
cargo run --locked -p glidenfs-verify -- conformance "$CANDIDATE_BIN"
bash verify/pynfs.sh --case GETDINFO1 "$src" "$CANDIDATE_BIN"
target/debug/glidenfs-verify suite compare-probe GETDINFO1 "$RUN/linux" "$RUN/second"
```

For the complete selection, use each ID from
`awk '($3=="pNFS" && $1!="EID1b") || $1=="FFLG2" {print $1}' verify/pynfs.tsv`.
The runner uses upstream --force to run GETDINFO1 and LAYOUTRET1–3
independently of their dependencies. No upstream source edits were used.

All 74 pinned traces in the local `target/remaining.VHIgFLpU/done` mapping
were classified and all 37 comparisons failed as required. Paired capture
`5ec8a81a951deccc` passed the 18 independent checks with the same candidate
SHA-256 `a1c509cc1db76f97ec1970d036653d4d044497d44e246b93ec2bc91e32b40107`.
The recheck and paired run used debug verifier
`60d014d6b936c13527a1382d4f5f0c40c8c2a4fb660b1df010c04b91ccf9e783`.
A separate decode with the pinned pynfs XDR bindings verified requests and
results for XIDs 153–170, OPEN at 135, and the subsequent two READs on both
peers. Earlier runs `064520da1b6078fd`, `3ff2301392580501` and
`70b97cf96fb7e60b` stopped during callback or delegation checks before
any layout evidence. These local checks provide no production qualification.
