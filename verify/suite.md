# Upstream NFSv4.1 conformance tests

The independent [linux-nfs/pynfs client](https://github.com/linux-nfs/pynfs/tree/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e) checks both servers over TCP using AUTH_SYS with default UID and GID 1000. The identity cases use a second asserted identity as well. Matching verdicts establish agreement on these assertions only. They cannot establish identical replies, full RFC coverage, restart behavior or compatibility with every NFS client.

| Runner option | Cases | What it covers | Recheck command after `suite` |
| --- | ---: | --- | --- |
| No option (smoke) | 15 | COMPOUND, EXCHANGE_ID, session lifecycle, SEQUENCE, replay, reclaim completion, OPEN and RENAME | `compare` |
| `--baseline` | 101 | Smoke plus 86 cases including client replacement, bounded channel limits, replay of RENAME, security info, locks, current stateids, anonymous I/O and share state | `compare-baseline` |
| `--expanded` | 107 | Baseline plus six cases using a precreated directory and regular file for PUTFH, LOOKUPP, RENAME and VERIFY | `compare-expanded` |
| `--extended` | 114 | Expanded plus LKPP1a, PUTFH1a, RNM2a and RNM3a on a symlink, COUR4 on compatible share reservations, DELEG9 on read delegation refusal during a conflicting write open and SEQ4 on implicit binding | `compare-extended` |
| `--identity` | 11 | [Client identity comparisons](identity.md) with two AUTH_SYS assertions | `compare-identity` |
| `--case ID` | Any registered ID | [Choose its fixture](#selection-and-gaps), including standalone conditional probes | Profile command or `compare-probe ID` |
| `--protection` | 1 | [EID50](protection.md) with AUTH_SYS, preserves upstream failure before SET_SSV | `compare-protection` |
| `--lease` | 5 | Separate checks of expired locks, share reservations and unconfirmed client records | `compare-lease` |
| `--courtesy COUR1` or `--courtesy COUR7` | 2, one per run | [Lock after two leases and conflicting OPEN after 1,000 clients](courtesy.md) | `compare-courtesy COUR1` or `compare-courtesy COUR7` |
| `--reboot [REBT_ID]` | 11, one per run | OPEN reclaim across service restarts, duplicate and late recovery, capacity | `compare-reboot [REBT_ID]` |
| `--callbacks` | 2 | CB_NULL with a transient program number and the registered callback version | `compare-callbacks` |
| `--callback-parameters` | 2 | CREATE_SESSION with mixed callback flavors and a nonexistent server handle | `compare-callback-parameters` |
| `--binding` | 1 | DESTROY_SESSION on a second connection before and after SEQUENCE | `compare-binding` |
| `--cross-fs` | 1 | LKPP4 crossing from the pseudoroot to v000 and back. Requires a Python 3 CLI adapter. | `compare-cross-fs` |
| `--tree` | 16 | LOOKUPP, PUTFH and RENAME checks with preexisting FIFOs, sockets and device inodes | `compare-tree` |
| `--special` | 3 | CREATE and cross-directory RENAME of a symlink, FIFO and socket | `compare-special` |
| `--special-nodes` | 2 | Block device CREATE attempts in RNM1b and RNM1c | `compare-special-nodes` |
| `--utf8` | 3 | COMPOUND tags and both RENAME components | `compare-utf8` |
| `--xdr` | 3 | Unknown operation numbers and oversized EXCHANGE_ID and CREATE_SESSION arrays | `compare-xdr` |
| `--errors` | 9 | Minor version precedence, empty and reserved components, replay of failed operations | `compare-errors` |
| `--session-limits` | 2 | Forechannel slot negotiation and repeated CREATE_SESSION errors | `compare-session-limits` |
| `--session-errors` | 8 | EXCHANGE_ID roles, session setup flags, unknown client and session IDs, filehandle format and negotiated request limits | `compare-session-errors` |

## Live comparison

Each server has a 300-second lifetime limit. Each driver has a 180-second
wall-clock deadline, including cleanup. The `--lease` profile raises those
bounds to 780 and 660 seconds per side. The `--reboot` profile uses 420
and 300 seconds and limits each driver output stream to 64 MiB. Rechecking
accepts up to 16 MiB of decoded traffic, or 64 MiB for the 1,000-file cases. Timeouts or
truncated records fail the run.

Run as an unprivileged user from the project root. Use the [Linux fixture prerequisites](linux/README.md). The external suite needs Git, GNU coreutils and Python with setuptools, gssapi, ply and either xdrlib or xdrlib3. On Python 3.13 use xdrlib3. These dependencies are specific to the upstream driver. Offline replay and normal Cargo checks need no Python.

The Mise tasks look for a Git object store under `target/pynfs-src` or the path in `PYNFS`. For a new workspace fetch the pinned commit once. No checkout or modifications to upstream are required. Recreate these inputs after `cargo clean` if they live under `target`.

```sh
cargo build --locked -p glidenfs-verify
pin=$(target/debug/glidenfs-verify suite pin)
src=$PWD/target/pynfs-src
git init -q "$src"
git -C "$src" fetch --depth=1 https://github.com/linux-nfs/pynfs.git "$pin"
```

Use an environment that already provides the dependencies, or set one up under `target`. On Debian 13, python3-venv and python3-gssapi provide the virtual environment and the native GSSAPI module. Building gssapi from source instead requires Python headers, a C compiler and Kerberos development tools including krb5-config.

```sh
/usr/bin/python3 -m venv --system-site-packages target/pynfs-env
export PATH="$PWD/target/pynfs-env/bin:$PATH"
python3 -m pip install setuptools==78.1.1 ply==3.11 xdrlib3==0.1.1
python3 -c 'import gssapi, setuptools, ply, xdrlib3'
```

Check the fixture first. This launches two independent Linux nfsd guests. It explicitly reports a Linux control even when both pass.

```sh
export TMPDIR=/dev/shm
bash verify/pynfs.sh --extended "$src"
```

To compare a candidate, pass a **trusted local executable** as the second argument. It runs under your account with ordinary host permissions. The driver invokes it as `BIN 127.0.0.1 PORT VOLUME_ROOT 127.0.0.1`. It must bind the supplied loopback address and port, print `READY` on its own line after startup and remain running until terminated. Both fixtures receive a fresh `v000/suite-<random>/tmp` directory. Upstream removes entries under that directory. The command never accepts an existing export or an arbitrary server address.

```sh
bash verify/pynfs.sh "$src" "$CANDIDATE_BIN"
bash verify/pynfs.sh --expanded "$src" "$CANDIDATE_BIN"
bash verify/pynfs.sh --extended "$src" "$CANDIDATE_BIN"
bash verify/pynfs.sh --protection "$src" "$CANDIDATE_BIN"
bash verify/pynfs.sh --lease "$src" "$CANDIDATE_BIN"
```

The runner verifies the archived source and registry hashes, builds the xdr, rpc and nfs4.1 components separately and runs the same test list against each fixture. Both `--expanded` and `--extended` seed `tree/file` and `tree/dir` alongside `tmp`. The latter adds a relative symlink `tree/link` pointing to `file`. The runner checks these objects on the candidate after shutdown. Preserve rejected runs. Evidence is private and includes server and client logs, scratch files, the generated bindings and the pinned source under the printed `target/pynfs.*` directory.

Both `mise run verify:control` and `mise run verify` use the **114-case extended profile**. The 107-case list remains available to reproduce earlier comparisons. COUR4 checks two clients holding compatible write opens that deny reads. SEQ4 uses the same client's new TCP connection. It checks acceptance of SEQUENCE on that connection, leaving explicit binding, principal changes and reconnect recovery untested.

Run `--lease` separately. Each case waits for the server's advertised lease plus ten seconds. With Linux at 12 seconds and a candidate at 90 seconds, the two drivers spend about 612 seconds asleep in total. Both servers must keep the transport open during each wait. COUR2 checks a conflicting lock after expiry. COUR3, COUR5 and COUR6 check conflicting opens after expiry. EID9 checks that CREATE_SESSION works inside the lease and returns STALE_CLIENTID for a separate unconfirmed record after expiry. These cases check outcomes after a delay. They cannot establish the precise expiry instant, renewal under concurrent traffic or recovery across restarts.

The verifier requires four matching sleep and wakeup pairs from the courtesy cases. EID9 sleeps directly without logging that interval. On each side the runner measures total driver time in centiseconds using Linux `/proc/uptime`. The lease gate requires this duration to cover at least five full waits, including EID9. Captures missing `elapsed-centiseconds` cannot satisfy that gate. The measured interval includes driver setup and cleanup.

[RFC 8881 §8.4.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.4.3) permits a server to release locks at expiry or keep them until a conflict. Expired locks must yield to conflicting requests in either case. [§18.35.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.35.4) recommends removing unconfirmed records after a lease. The EID9 gate requires Linux's observed behavior for that recommendation.

To recheck a pair from that directory without starting either server, set `RUN` to its path and run

```sh
target/debug/glidenfs-verify suite compare-extended "$RUN/linux" "$RUN/second"
```

Choose the recheck command in the table for the profile you ran. The [upstream driver](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/testserver.py#L353-L374) can return zero when tests fail. The Rust verifier requires one PASS for every selected ID and function on both sides, exact totals, complete diagnostics for the selected profile, matching scratch names, distinct ports and consistent roles. Even matching failures, warnings or skips reject the run. SECNN2 and CSESS26 print two extra records, checked strictly for the AUTH_SYS fixture. The verifier accepts blank diagnostic lines only immediately after the expected COUR3–6 messages. A candidate must leave its scratch directory empty except in the special-file profile, which verifies the retained objects directly. The logs and hashes are local evidence. Anyone able to edit them can change the record. The Linux launcher hash does not identify a kernel image.

## Callback probes and connection binding

These opt-in profiles run the unchanged driver with `--showtraffic`. Both comparisons **failed** on 2026-12-18 UTC with Linux nfsd 6.12.74+deb13+1-amd64, Python 3.13.5 and candidate SHA-256 `f36c23a471b0bbe64e41611d857cc808721c6924e8bb50e589ba6acd24131338`. Run each command separately. An individual capture can pass while the comparison exits nonzero.

| Command | Linux nfsd | Candidate |
| --- | --- | --- |
| `bash verify/pynfs.sh --callbacks "$src" "$CANDIDATE_BIN"` | 0/2. Backchannel flag set, no CB_NULL observed within either ten-second wait. | 0/2. Flag clear, no CB_NULL observed. |
| `bash verify/pynfs.sh --binding "$src" "$CANDIDATE_BIN"` | 0/1. The first DESTROY_SESSION returned NFS4_OK. The test stopped there. | 1/1. The first request failed with CONN_NOT_BOUND_TO_SESSION. SEQUENCE and the second request succeeded. |

[CSESS20 and CSESS21](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_create_session.py) install temporary RPC checks. The verifier requires exactly one report each of program `0x40000004` and version `1` in the observed test order. Setup, CSESS21 and cleanup use program `0x40000000`. All four sessions request AUTH_NONE for callbacks. Each must negotiate a backchannel and log one CB_NULL handler invocation between its CREATE_SESSION request and the next EXCHANGE_ID or end of trace. This rejects a missing setup probe followed by a late callback during CSESS21. [CB_NULL](https://www.rfc-editor.org/rfc/rfc8881.html#section-19.1) carries no session ID. These timing checks are specific to this fixture and cannot establish session identity, validate the callback reply or exercise CB_COMPOUND.

[DSESS9001](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_destroy_session.py) checks both DESTROY_SESSION replies. The verifier additionally checks the intervening SEQUENCE result. [RFC 8881 §18.37.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.37.3) requires an associated connection. [§15.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.2) lists CONN_NOT_BOUND_TO_SESSION as a valid error for DESTROY_SESSION. The gate retains that upstream expectation despite the Linux result.

## Mixed callback parameters

Run `bash verify/pynfs.sh --callback-parameters "$src" "$CANDIDATE_BIN"` and
recheck with `target/debug/glidenfs-verify suite compare-callback-parameters "$RUN/linux" "$RUN/second"`.

[CSESS16 and CSESS16a](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_create_session.py#L245-L275)
use AUTH_SYS on the forechannel. They offer AUTH_NONE first, then AUTH_SYS
and RPCSEC_GSS in opposite orders. The verifier checks both arrays including
the five versus zero supplementary groups and both placeholder handles.
It matches each CREATE_SESSION to the client and sequence from EXCHANGE_ID.
Neither fixture has issued the fore handle `Handle from server`.
[RFC 8881 §18.36.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.3)
requires NFS4ERR_NOENT for this case, even with other flavors available.
The verifier requires that status on both the operation and COMPOUND.
The unchanged driver expects NFS4_OK.

| Fixture | CREATE_SESSION in both cases | Upstream | RFC check |
| --- | --- | --- | --- |
| Linux nfsd 6.12.74+deb13+1-amd64 | NFS4_OK | 2/2 | 0/2 |
| GlideNFS SHA-256 `492288f5358fd2fa27cecd112c31614f4f8046ce66fd8bb48ccf7463e8027de8` | NFS4ERR_NOENT | 0/2 | 2/2 |

The paired comparison **failed**. Both verdicts remain visible. This profile
does not exercise an established GSS context or a callback RPC.

## LOOKUPP across filesystems

Run `bash verify/pynfs.sh --cross-fs "$src" "$CANDIDATE_BIN"` and recheck with
`target/debug/glidenfs-verify suite compare-cross-fs "$RUN/linux" "$RUN/second"`.
Each disposable KVM guest mounts `v000` separately. Both attempts use
`--usespecial=/v000` with the usual private `/v000/suite-<random>` scratch path.

**The original CLI exits 2 before LKPP4 runs.** On Python 3.13.5 the pinned
[option parser](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/testserver.py#L266-L285)
compares a text character with a byte string, rejecting the absolute path.
Each side keeps the original arguments, output and exit status in `original.*`.
A private `testserver-lkpp4.py` encodes that path with `os.fsencode` and
uses one-byte slices at both ends. The [verifier](../crates/verify/src/suite/cross_fs.rs)
pins the exact diff and SHA-256 of both CLIs and the unchanged
[LKPP4 test](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_lookupp.py#L124-L142).
The adapted attempt must use the same arguments.

With the adapter, Linux nfsd 6.12.74+deb13+1-amd64 and GlideNFS
`492288f5358fd2fa27cecd112c31614f4f8046ce66fd8bb48ccf7463e8027de8` each
passed the test. The verifier requires a successful SEQUENCE, PUTROOTFH,
GETFH, LOOKUP of `v000`, GETFH, LOOKUPP and GETFH in one request.
The middle handle must differ and the last must equal the first
([RFC 8881 §18.14.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.14.3)).
**The comparison remains nonzero.** An adapted run earns no unmodified pass.

LKPP4 does not query filesystem IDs. The separate [wire test](../crates/verify/src/wire/conformance/namespace.rs)
also checks the FSID change and MAXNAME. Both manifests in local capture
`2e6c2f755c4b499f` recorded the crossing and MAXNAME 255. The overall wire
run failed later on the candidate's response to a 256-byte LOOKUP.

## Existing special files

Run `bash verify/pynfs.sh --tree "$src" "$CANDIDATE_BIN"` with a trusted
Linux executable and the OpenBSD version of netcat installed. Both
servers run inside disposable guests on ext4 mounted with `nodev`.
The guest creates the four special inodes and verifies their identity
and attributes after the suite. The candidate permits metadata lookup
and rejects data opens for these types. Creation of special files
over NFS remains outside this profile.

## Creating and renaming special files

Run `bash verify/pynfs.sh --special "$src" "$CANDIDATE_BIN"`. Each
server gets a fresh ext4 guest mounted with `nodev`. The unmodified
driver runs RNM1a, RNM1f and RNM1s with `--showtraffic --nocleanup`.
Skipping the final deletion lets the guest inspect the actual result.
It requires three case directories with the same timestamp, each
containing only an empty `dir1` and `dir2/bar`. It checks inode type,
owner, link count, mode and exact symlink contents without following
the link or opening a socket or FIFO. The candidate inherits umask
077. The guest disks are disposable.

The [traffic check](../crates/verify/src/suite/traffic.rs) ties each
CREATE to a successful RENAME on the same session. Both special nodes
must acknowledge MODE and have mode 0755. Linux reports MODE set on
a symlink even though its mode is 0777. This is reported separately.
The candidate must leave that bit clear. Recheck the pair with
`target/debug/glidenfs-verify suite compare-special "$RUN/linux" "$RUN/second"`.

## Block device CREATE attempts

Run `bash verify/pynfs.sh --special-nodes "$src" "$CANDIDATE_BIN"` and recheck
with `target/debug/glidenfs-verify suite compare-special-nodes "$RUN/linux" "$RUN/second"`.
Both sides use the disposable KVM guests from `--tree`. The export is mounted
with `nodev`. The guest checks the seed metadata and an empty scratch directory
after cleanup. Neither test opens a device.

[RNM1b and RNM1c](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_rename.py#L55-L90)
both send NF4BLK with device numbers 1 and 2, despite RNM1c's character
device label. The [traffic check](../crates/verify/src/suite/traffic/nodes.rs)
ties each request to its client, session and `dir1/foo` path, requires
success before CREATE, and checks the final operation and COMPOUND status.

| Fixture | CREATE in both cases | Upstream |
| --- | --- | --- |
| Linux nfsd 6.12.74+deb13+1-amd64 | NFS4ERR_PERM | 0/2 |
| GlideNFS SHA-256 `492288f5358fd2fa27cecd112c31614f4f8046ce66fd8bb48ccf7463e8027de8` | NFS4ERR_BADTYPE | 0/2 |

[RFC 8881 §15.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.2)
permits both outcomes. Linux denied the operation for the unprivileged
fixture identity ([§15.1.6](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.6)).
GlideNFS does not support creating this type
([§15.1.4.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.4.1)).
The verifier requires each fixture's specific error. **Both tests failed
on both servers before RENAME.** Block device RENAME and character device
CREATE remain untested by these cases.

### Independent device checks

Use the same KVM prerequisites as `--tree`, including `nc.openbsd`.

```sh
CANDIDATE="$PWD/target/release/glidenfs" cargo test --locked -p glidenfs-verify --bin glidenfs-verify live_ext4_device_moves -- --ignored --nocapture
```

The [wire client](../crates/verify/src/wire/conformance/namespace/devices.rs)
sends distinct NF4BLK and NF4CHR requests, replays each rejection and
checks for side effects. To reach RENAME despite those rejections it
uses two existing inodes on disposable `nodev` ext4 mounts. It moves
each inode from `tree` to `tmp` and back. At the intermediate step the
guest checks the old path is absent and matches the moved entry to
the original inode, mode, type, owner, link count and device numbers.
On return it checks the entire seed and empty scratch directory. Look
for `OBSERVED MOVED` and `OBSERVED CLEAN` in each guest's stdout. The
test uses metadata only and earns no additional upstream passes.

## UTF-8 cases

Run `bash verify/pynfs.sh --utf8 "$src" "$CANDIDATE_BIN"` and recheck
with `target/debug/glidenfs-verify suite compare-utf8 "$RUN/linux" "$RUN/second"`.
The upstream `negative` group covers COMP3, RNM8 and RNM9. The verifier
checks all 24 entries of the [pinned list](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/environment.py#L334)
in order for each case against pynfs's decoded traffic. It requires
INVAL for the empty tagged COMPOUND, including the echoed tag, and
for the final RENAME after a successful prefix in the same directory.

Each loop stops at its first unexpected reply. In the local run against
Linux and GlideNFS `72ad09ea`, both returned OK for COMP3, NOENT for RNM8
and OK for RNM9 on the first vector. All three cases failed on both
servers. The unexecuted vectors remain untested by that run. The list
includes U+FFFE, a noncharacter with a well-formed encoding under
[RFC 3629 §4](https://www.rfc-editor.org/rfc/rfc3629.html#section-4).
Keep the upstream verdict separate from [RFC 8881 §14.5](https://www.rfc-editor.org/rfc/rfc8881.html#section-14.5).

On `05f40a8b`, COMP3 reached vector eight and failed on U+FFFE. RNM8
and RNM9 still stopped at vector one. The [wire tests](README.md#utf-8-tags-and-byte-preserving-names)
exercise all vectors even where pynfs stops. See the [tag and component
policy](protocol.md#utf-8-tags-and-component-names) for the distinct verdicts.

## Protocol errors and replay

Run `bash verify/pynfs.sh --xdr "$src" "$CANDIDATE_BIN"` for COMP5,
CSESS19 and EID3. The upstream tests permit RPC GARBAGE_ARGS. This
comparison requires the same NFS-level errors observed with Linux.
A different permitted outcome still fails the comparison. Determine
its protocol status under [RFC 8881 §16.2.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-16.2.3).

The verifier checks all five illegal-opcode requests in order and
requires OP_ILLEGAL and NFS4ERR_OP_ILLEGAL in the results. The other
two tests issue asynchronous requests. Their BADXDR results appear
in stdout before the summary. The verifier matches each to the
corresponding request in stderr, including the tag and operation.
The tag alone cannot identify these tests because an asynchronous
call can reuse the tag from the last synchronous call.

Run `bash verify/pynfs.sh --errors "$src" "$CANDIDATE_BIN"`. Inspect the
decoded requests and responses in each fixture's `stderr` alongside
the upstream table. The table checks these outcomes.

* COMP4a and COMP4b require MINOR_VERS_MISMATCH and no operation
  results for minor version 50, including a request with OP_ILLEGAL.
* RNM6 and RNM7 require INVAL for an empty source or target. RNM7 also
  has a missing source, so it checks error precedence. RNM10 and RNM11
  require BADNAME for `.` and `..` in either position. A warning fails
  the profile even when pynfs permits the alternative response.
* SEQ9c, SEQ9d and SEQ9e request cached replies for a failed LOOKUP,
  RENAME and OP_ILLEGAL, respectively. The first two require INVAL
  for empty components under [RFC 8881 §18.13.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.13.3)
  and [§18.26.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.26.3).
  The driver retries with the same sequence number, removes the
  successful SEQUENCE result and clears both tags before comparing
  re-encoded results. Check session, sequence and slot IDs in the
  trace. [§2.10.6.1.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.1.1)
  permits recomputing status flags and highest slot limits.
  Matching results alone cannot distinguish a cache hit from re-execution.

Run `bash verify/pynfs.sh --session-errors "$src" "$CANDIDATE_BIN"`
separately. This profile also requires matching decoded requests and
replies. A lost response, wrong operation or earlier failure fails the run.

* CSESS3 requires STALE_CLIENTID for an unissued client ID. CSESS15
  offers flags 15 on a newly exchanged ID. The latter checks the Linux
  and upstream INVAL expectation for a reserved bit. [§18.36.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.3)
  defines three bits without specifying this rejection explicitly.
* [EID1b](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_exchange_id.py#L54-L69)
  establishes a session without requesting a role. On that session
  another owner requests USE_PNFS_DS. Require a distinct client ID,
  the original session and a successful SEQUENCE. Check the role bits on
  both replies. The Linux fixture advertises USE_PNFS_MDS, while GlideNFS
  advertises USE_NON_PNFS. Both roles appear in
  [RFC 8881 §13.1, Table 8](https://www.rfc-editor.org/rfc/rfc8881.html#section-13.1).
  The request is a hint. This case exercises no data server or layout.
* EID4 and EID7 require INVAL for [EXCHANGE_ID](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.35.3)
  with an undefined flag and a response-only flag, respectively.
* PUTFH2 expects [BADHANDLE](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.2.1)
  for the three-byte handle `abc`. SEQ5 expects BADSESSION on an unknown session.
* SEQ6 negotiates a 512-byte request limit and sends a LOOKUP with
  a 500-byte name. The request exceeds the limit including protocol
  headers. [§2.10.6.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.10.6.4)
  permits REQ_TOO_BIG on SEQUENCE or a later operation.

## Session limits

Run `bash verify/pynfs.sh --session-limits "$src" "$CANDIDATE_BIN"` and
recheck with `target/debug/glidenfs-verify suite compare-session-limits "$RUN/linux" "$RUN/second"`.
Both servers run in disposable 512 MiB KVM guests using the trusted
AUTH_SYS fixture and unseeded scratch directories. The ordinary deadlines
apply. Each driver output stream is limited to 64 MiB. The verifier checks
the guest binary against the candidate digest and requires its absence
on the Linux side.

* [CSESS22](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_create_session.py#L389)
  offers 2,049 forechannel slots. Require 1–2,048 in the reply for this
  test. [RFC 8881 §18.36.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.3)
  does not set a universal limit of 2,048.
* [CSESS29](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_create_session.py#L513)
  creates one valid session. Check all 10,000 SEQUENCE successes on
  slot zero in order. Each is followed by CREATE_SESSION with a 10-byte
  backchannel request limit and must receive TOOSMALL for the test.
  The final standalone offer restores the limit to 8,192 bytes.

All 10,000 attempts and the corrected request reuse the same
**CREATE_SESSION sequence ID**. Only the outer SEQUENCE advances.
[§18.36.4 phase 2](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.36.4)
calls for replaying the cached error when the ID matches. The verifier
reports the final wire result separately. A cached TOOSMALL fails
pynfs, which expects OK. A fresh OK disagrees with the replay rule.
Neither result proves that the server releases memory after 10,000
distinct allocation attempts. That requires fresh CREATE_SESSION
sequence IDs and independent resource observations.

## Reclaim after service restart

Select one [upstream reboot test](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_reboot.py) per invocation.
Omitting the ID selects REBT1. Each test uses fresh disposable guests.

```sh
id=REBT3a
bash verify/pynfs.sh --reboot "$id" "$src" "$CANDIDATE_BIN"
# Set RUN to the printed private directory for the same ID.
target/debug/glidenfs-verify suite compare-reboot "$id" "$RUN/linux" "$RUN/second"
```

| ID | Recovery under test |
| --- | --- |
| REBT1 | One client reclaims one OPEN using its original handle. |
| REBT2a, REBT2b, REBT2c | 10, 100 or 1,000 clients each reclaim one OPEN. One extra client holds no files and completes last. |
| REBT3a, REBT3b, REBT3c | 10, 100 or 1,000 clients. Restart again after half have reclaimed and closed their files, then reclaim all. |
| REBT4a, REBT4b, REBT4c | 10, 100 or 1,000 clients. The first half try again and must receive NO_GRACE for OPEN and COMPLETE_ALREADY for RECLAIM_COMPLETE. |
| REBT5 | One client waits until five seconds before the advertised lease ends, then reclaims 42 files with a 250 ms pause after each OPEN. |

Pynfs reconnects when the [helper](linux/suite-helper) returns and
ignores its exit status. Each restart requires a helper record aligned
with independent [guest observations](linux/suite-reboot) of startup,
service stop and replacement readiness. The guest checks the file count,
device and inode identities across each restart and an empty test directory
after cleanup.

For reboot comparisons the guest sets the Linux lease and initial
grace to 90 seconds when the reboot helper is present. The verifier
requires a 90-second lease in every sampled GETATTR on both sides.
Earlier captures with a 12-second Linux lease fail that check.
With a 12-second Linux grace the 1,000-client
workload sometimes got a successful OPEN where pynfs expected GRACE.
That is consistent with expiry, though the capture lacks per-RPC
timestamps. Other Linux profiles retain their 12-second configuration.

Linux stops all nfsd threads and starts four again while retaining
nfsdcld, its database and the mounts. The fixture checks that grace is
active on restart. The candidate guest requires exit 137 after SIGKILL
and relaunches the same executable with `--recovery`, retaining its key,
client snapshot and backing filesystem.

The decoded requests must show rejection of the old client ID, a fresh
exchange, successful CLAIM_PREVIOUS using the original filehandle and
RECLAIM_COMPLETE. REBT2–5 also check BADSESSION on stale sessions and
match each client's recovery sequence and CLOSE replies. The verifier
checks that total driver time covers the expected waits, including the
final lease plus five seconds. It cannot time individual RPCs. Both
kernels and disks remain online. See [mounted recovery](restart.md)
for locks and VM loss.

REBT2–4 require GRACE on ordinary opens until the extra client completes,
then expect successful opens. Pynfs warns on delayed release and the
verifier rejects warnings. REBT5 expects grace to extend while reclaims
keep arriving. [RFC 8881 §8.4.2.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.4.2.1)
allows additional recovery time and some earlier safe grants. A mismatch
with these tests requires investigation of the server's prior state and
conflict guarantees before concluding that it violates the RFC.

REBT3 reclaims the first half's files again **after** a successful
CLOSE before the second restart. Its expected result reflects tracking
at the client level. Passing this case cannot demonstrate that each
reclaimed OPEN existed immediately before the last restart.

REBT2c, REBT3c and REBT4c each need 1,001 simultaneous sessions on
one export during setup. After restart REBT4c creates 500 additional
sessions for duplicate reclaims. The driver starts cleanup with another
session before destroying the others, so budget for 1,502 sessions on
that export. With a 256-session limit the extra client and 255
file holders exhaust capacity. CREATE_SESSION then returns NOSPC before
the helper runs. Cleanup can hit the same limit. [§15.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.2)
lists NOSPC for CREATE_SESSION. These failures supply no candidate
recovery evidence.

Each reboot guest sets its soft file descriptor limit to 4,096. The
1,000-file comparisons require a `NOFILE` record in `fixture.stderr`
at startup and after each restart. The guest checks PID 1 and the
GlideNFS process or nfsdcld in `/proc`. Linux nfsd holds open files in
the kernel. The guest reports the separate limit for rpc.mountd, which
can lower its own limit to 1,024. Host limits stay unchanged.

## Selection and gaps

The [inventory](pynfs.tsv) names every registered test once. Each live run compares all 266 IDs and flag lists against the pinned driver's `--showcodesflags`. Test names, dependencies and fixture requirements come from the [registered modules](https://github.com/linux-nfs/pynfs/tree/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests). The five declared dependencies are CSESS6 on CSESS9, GETDINFO1 on GETDLIST1 and LAYOUTRET1–3 on GETLAYOUT1. None run implicitly.

```sh
target/debug/glidenfs-verify suite inventory
target/debug/glidenfs-verify suite cases
target/debug/glidenfs-verify suite baseline-cases
target/debug/glidenfs-verify suite expanded-cases
target/debug/glidenfs-verify suite extended-cases
target/debug/glidenfs-verify suite identity-cases
target/debug/glidenfs-verify suite protection-cases
target/debug/glidenfs-verify suite lease-cases
target/debug/glidenfs-verify suite courtesy-cases COUR1
target/debug/glidenfs-verify suite courtesy-cases COUR7
target/debug/glidenfs-verify suite reboot-cases
target/debug/glidenfs-verify suite callback-cases
target/debug/glidenfs-verify suite callback-parameter-cases
target/debug/glidenfs-verify suite binding-cases
target/debug/glidenfs-verify suite tree-cases
target/debug/glidenfs-verify suite cross-fs-cases
target/debug/glidenfs-verify suite special-cases
target/debug/glidenfs-verify suite special-node-cases
target/debug/glidenfs-verify suite utf8-cases
target/debug/glidenfs-verify suite xdr-cases
target/debug/glidenfs-verify suite error-cases
target/debug/glidenfs-verify suite session-error-cases
target/debug/glidenfs-verify suite session-limit-cases
```

Use `--case ID` to select any of the 266 pinned IDs. Existing grouped
profiles keep their complete fixture and assertions. For example, selecting
a smoke case runs the extended profile that contains it. Print the
selection with `suite route` before running. In the examples below, set
`run` to the private directory printed by the corresponding live command.

```sh
target/debug/glidenfs-verify suite route DELEG1
bash verify/pynfs.sh --case DELEG1 "$src" "$CANDIDATE_BIN"
target/debug/glidenfs-verify suite compare-probe DELEG1 "$run/linux" "$run/second"
```

The previous profiles cover 185 distinct IDs. The identity profile adds
11. The remaining 70 each have a standalone invocation in fresh paired
guests with traffic recording. **Selection counts include failures**.
For each of the five cases with a declared dependency, `--case` uses the
pinned driver's `--force` to exercise the body independently. It cannot
prove the dependency. Keep the original grouped CSESS6 result as well.
The checker rejects mismatched roles, ports, scratch paths or fixture
identities even if an upstream row failed.

| Standalone cases | Count | What to inspect |
| --- | ---: | --- |
| pNFS and flex layout stress | 37 | [Case dispositions](conditional.md) and [wire checks](layouts.md). Inspect the MDS role, layout types, OPEN and LAYOUTGET. EID1b remains in session errors. |
| Delegation | 13 | [Backchannel checks](delegation.md). Separate a denied grant from a working recall. |
| CALLBACK1 | 1 | [Lock notification](notify.md). The driver gets 300 seconds. EOF at the manual prompt cannot establish targeted expiry. |
| DSESS9006 | 1 | Both peers can pass without a single LOCK. The verifier records the stub and rejects that as proof of a conflict. |
| v4.2 | 18 | Request minor version 2 explicitly. Both v4.1 fixtures reject initialization before the case body. |

### Minor-version exclusions

The pinned [case inventory](pynfs.tsv) names each test. The 18 cases
below require features outside the [v4.1 operation set](https://www.rfc-editor.org/rfc/rfc8881.html#section-17).
They cannot qualify a v4.1 server by succeeding or failing. The last
two rows lack a minor-version filter. Their operations determine applicability.

| Case IDs | Pinned client behavior | Specification |
| --- | --- | --- |
| ALLOC1, ALLOC2, ALLOC3 | [st_sparse](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_sparse.py) selects minor 2 or later and issues ALLOCATE | [RFC 7862 §15.1](https://www.rfc-editor.org/rfc/rfc7862.html#section-15.1) |
| XATT1–XATT11 | [st_xattr](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_xattr.py) selects minor 2 or later and requires xattr_support or extended attribute operations | [RFC 8276](https://www.rfc-editor.org/rfc/rfc8276.html) |
| COPY5 | [st_copy](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_copy.py#L12-L29) issues COPY with length zero | [RFC 7862 §15.2](https://www.rfc-editor.org/rfc/rfc7862.html#section-15.2) |
| FFLS2, FFLS3, FFLS4 | [st_flex](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_flex.py#L412-L603) calls LAYOUTSTATS through the shared helper | [RFC 7862 §15.7](https://www.rfc-editor.org/rfc/rfc7862.html#section-15.7) |

## Historical controls

```sh
cargo run --locked -p glidenfs-verify -- suite replay
```

[Saved tables](fixtures/suite) from disposable Linux nfsd and NFS-Ganesha VFS 4.3 trials on 2026-12-18 UTC retain only the final upstream output tables and totals. Linux and Ganesha passed after grace. A Ganesha invocation during grace returned six failures and exited zero. The replay must reject that result. Historical controls deliberately carry no fresh server or candidate verdict.

The same date's [Linux baseline](fixtures/suite/baseline-linux.txt) and [early candidate](fixtures/suite/baseline-milestone.txt) preserve upstream stdout for Rust regression tests. Linux passed 101/101. Candidate SHA-256 `d7e0470de88ceda5380c928acb2e77f559f43e890f81e4a8c28e33f40eb35ee3` passed 66/101 despite passing all 15 smoke tests. On the expanded list [the same binary](fixtures/suite/expanded-milestone.txt) passed 70/107. [Linux](fixtures/suite/expanded-linux.txt) passed 107/107 in both control runs. LKPP1r and VF1r exposed two more failures. Use live captures for any later binary.
