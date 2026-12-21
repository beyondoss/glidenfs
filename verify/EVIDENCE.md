# Independent evidence for audit rows

Brief for the family lanes (sessions, state, locking, namespace, io-recovery, remainder). A lane adds
table rows, one paired Rust case and, rarely, an operation layout. It writes no new Python.

## What counts

An audit row (`verify/audit/<family>.md`, ids like `SL3`, `ST-T02`) is **verified** when a recorded
Linux nfsd and GlideNFS ran the same COMPOUND sequence and an independent decoder shows:

1. GlideNFS gives the outcome the RFC requires (the row's `expect` and `assert`), and
2. Linux gives the same outcome, or the row declares `[row.deviation.linux]` (a reason and the outcome
   Linux gives) and Linux gives exactly that. This is "reference deviates; RFC decides". An undeclared
   difference is a **mismatch**, never a silent pass, and a declared deviation Linux does not show is
   also a mismatch, and
3. every pynfs code listed in `pynfs` has the same result on both peers (GlideNFS PASS, unless the row
   carries a `pynfs_waiver`).

A row is **observed** when its GlideNFS exchange was recorded and decodes. The audit prints one line per
family: `Row evidence · sessions: 19 verified / 19 observed / 165 total`. `total` is every id in the
family's audit file plus any table row. Wire evidence is not persistence or durability evidence: a row
whose RFC outcome is only visible on disk or after a restart does not belong in this mechanism (say so
in the audit row).

## Parts

| Part | Where | Job |
|---|---|---|
| Table | `verify/evidence/<family>.toml` | rows: audit id, RFC span (Duvet byte offsets), checks, deviations, pynfs codes |
| Recorder | `crates/verify/src/wire/evidence.rs` | sends the COMPOUNDs, writes `client.wire` and `evidence.json` per peer |
| Case | `crates/verify/src/wire/<family>_rows.rs`, `live_ext4_<case>` in `fixture/paired.rs` | the COMPOUND sequence; no verdicts |
| Decoder | `verify/duvet/wirecap.py` | reads capture bytes with its own XDR tables; imports no server, verifier or pynfs code |
| Core | `verify/duvet/rowev.py` | decides rows, runs the tamper controls, prints the family line |
| Hooks | `verify/duvet/evidence.py` (`rows_<family>` step, `row_evidence` readback), `audit.py` (prints the line) | generic, nothing to edit per family |

Independence rule: the decoder and core never import `crates/`, `glidenfs`, `commit_wire` or any server
code. A failing decode is a finding, not a reason to loosen the decoder.

## Add a family

1. **Rows.** Create `verify/evidence/<family>.toml` with `family`, `audit = "verify/audit/<family>.md"`,
   one `[[case]]` (`name`, `test = "live_ext4_<name>"`) per paired test, and one `[[row]]` per audit row.
2. **RFC span.** Find the offset of the sentence the row quotes in the errata-corrected RFC 8881 text,
   the text Duvet indexes:
   `python3 verify/duvet/rowev.py locate "first words of the sentence" --inputs target/duvet/inputs`
   Put the first offset in `offsets` and the sentence's first words in `quote`. More offsets are allowed
   (restatements); only the first is checked against `quote`. The expected outcome comes from the RFC
   text, written before you read the server code for that path (fix-common.md test independence).
3. **Checks.** Each row has one or more checks (shorthand fields on the row are check one):

   ```toml
   [[row]]
   id = "SL7"                      # the audit id
   case = "sessions"
   offsets = [124254]
   quote = "A misordered new request"
   step = "seq-skip"               # label the Rust case gives this exchange
   expect = ["SEQUENCE:SEQ_MISORDERED"]   # (operation:STATUS) per result, in order
   assert = ["res.SEQUENCE.sr_sequenceid == at('seq-first').res.SEQUENCE.sr_sequenceid"]
   ```

   `expect` is the exact result list; `expect_any = [[...], [...]]` lists the outcomes the RFC allows.
   `assert` expressions see `req` and `res` (first operation of that name: `res.SEQUENCE.sr_slotid`,
   `res.status` is the COMPOUND status) and `at('step')` for another recorded exchange. Only comparison,
   `&`, `+`, `-`, `and`/`or`/`not`, `in`, `len` and attribute/subscript access are allowed. Use `req`/`res`
   field names from the RFC XDR. A check with several `[[row.check]]` tables needs every one to hold.
4. **Deviation.** If Linux gives a different result the RFC does not permit, record it on the check:

   ```toml
   [row.deviation.linux]
   why = "Linux answers INVAL; RFC 8881 §x.y.z requires BADXDR"
   expect = ["BIND_CONN_TO_SESSION:INVAL"]
   ```
   Never declare a deviation to hide a GlideNFS failure: a GlideNFS mismatch is a bug report for the
   family's fix lane. A row with no Linux counterpart sets `peers = ["glidenfs"]` and `solo = "why"`.
   **GlideNFS's own deviation.** When the lead has decided that GlideNFS keeps an answer the RFC does not
   give (a ledger decision), the check declares it. The check's `expect` stays the RFC's outcome:

   ```toml
   [row.deviation.glidenfs]
   why = "state.rs compares seqids in a 2^31 window"          # what GlideNFS does and why
   ledger = "B6 (lead, state-gaps lane): keep the 2^31 window" # the decision that accepted it
   rfc = "When one seqid value is less than this total slot count"  # the RFC sentence, opens one of the row's spans
   expect = ["SEQUENCE:OK", "PUTFH:OK", "CLOSE:OLD_STATEID"]   # what GlideNFS actually answers
   ```
   GlideNFS must give exactly that answer, which must differ from the RFC's `expect` (a declaration GlideNFS
   does not need is a mismatch), and `why`, `ledger`, `rfc`, `expect` are all required (else `rejected`). Linux
   is judged as for any row (against the RFC, or its own `[row.deviation.linux]`). Such a row is **never
   verified**: its state is `deviation`, it counts as observed, and the family line gains
   `(N GlideNFS deviations)` next to `verified / observed / total`. The tamper controls run on it.
   **Error set.** A row of the form "these are the only errors this operation returns" adds
   `[row.error_set]` with `op` and `allowed` (statuses other than OK, from the RFC's list; optional `min`,
   default 1, the least number of times the case must have sent the operation). The decoder checks every
   recorded exchange of the case in both peers, not only the row's step: each result of `op` is OK or in
   `allowed`. A status outside the set, or a case that never sent the operation, leaves the row unverified;
   the controls rewrite one recorded `op` result to a status outside the set in each peer.
5. **Operation layouts.** If a request or result uses an operation `wirecap.py` does not list, add one
   layout string to `ARGS` / `RESULTS` (grammar in the module docstring, taken from the RFC XDR).
   An operation without a layout stops decoding at that operation: rows may only check what precedes it.
6. **Case.** Copy `wire/sessions_rows.rs`. Build each COMPOUND with the helpers in `wire/evidence.rs`
   (`ops`, `sequence`, `then`, `setup`, `open_session`) and send it with `Recorder::call(step, rows, op count, ops)`;
   `Recorder::resend` sends the same bytes under a new XID (a retransmission). `rows` is
   `&[(row id, &[offsets])]`: the offsets must equal the table (`test_rowev_tables.py` checks every
   `const X: (&str, &[u64])` in `*_rows.rs`). Keep the case free of verdicts. Add `mod <family>_rows;`
   (cfg(test)) in `wire.rs` and a `live_ext4_<case>` test in `fixture/paired.rs` shaped like
   `live_ext4_sessions`. The test needs `#[ignore]` and the same `ext4_pair` harness. The decoder cannot see
   other sessions: use one TCP connection per capture, or add more named captures.
   **Two exports and a second principal.** A case that needs export B uses
   `ext4_pair_two_exports` instead of `ext4_pair` (it hands the case the address of B) and builds its recorder with
   `Recorder::new(A, ..).with_export_b(B)`; B has its own connection and capture (`client-b.wire`, listed in the
   manifest). `rec.to(Export::B)` sends every later `call` to B until `rec.to(Export::A)`. Create B's client,
   session and file on B (`client_on_b`, `walk_b` in `wire/locking_rows.rs`), then use A's session id, client id,
   file handle or stateid there; a step's `at('step')` assertions reach across both captures.
   The guest (`GLIDENFS_SECOND_EXPORT_PORT`, `verify/linux.sh`, `verify/linux/init`) gives both peers a second
   ext4 disk with the same tree: GlideNFS serves it as a second listener (`/export/b`, port 2050), Linux nfsd as
   a second export of its one server (`/export/b/v000`, `fsid=2`; reach it with `LOOKUP b`). Linux has ONE
   session, client id, file handle and stateid space for both exports, GlideNFS one per export, so a check where
   GlideNFS must refuse A's identifier on B declares the Linux answer as a deviation whose `why` says so; a
   stateid of another client is refused by both. Two principals: a case with `realm = true` runs under
   `verify/kerberos.sh` with `KRB5CCNAME=$GLIDENFS_CCACHE_COLLECTION` (a DIR collection holding alice and bob);
   `rec.sign(&["alice", "bob"])` opens one RPCSEC_GSS integrity context per principal on the one connection, and
   `rec.as_principal(i)` picks who sends. The capture holds the real signed frames; `wirecap.py` decodes the
   credential, control calls, `rpc_gss_svc_none` and `rpc_gss_svc_integrity` bodies (a differing inner seq_num
   is a decode error, the tamper control; checksums are recorded, not verified; krb5p is opaque, never guessed).
   In the guest both principals are granted on GlideNFS (`--krb5i SERVICE ADDR PORT ROOT "alice@R,bob@R"`).
   TI-11, TI-12, TI-14, TI-03 (`identity`) and CL10, DS10, SS18, SP2 (`machine`) are wired this way, and CL16, CL17, CL23, CS20, SL22, SL23, SS12, SP1 (`sessions_principals`; each step bob has refused uses a slot, session or client ID alice does not use again, so Linux's cached refusal cannot reach the next step). Linux nfsd
   gets its GSS contexts from gssproxy (`verify/linux/init`; the recorder installs the package): rpc.svcgssd passes
   no principal, so nfsd refuses SP4_MACH_CRED with SERVERFAULT.
   Not wired: a GSS context used on the other export (no RFC 8881 anchor).
7. **Run it.**
   - `cd verify/duvet && python3 -B -m unittest test_rowev test_wirecap test_rowev_tables` (needs `target/duvet/inputs`).
   - `~/.cache/tmp/gnfs-e2b.sh ... cargo clippy -p glidenfs-verify --all-targets -- -D warnings` and `cargo fmt --check`.
   - Push your branch to origin (the recorder clones from GitHub) and record on AWS:
     `~/.cache/tmp/gnfs-record-aws.sh --commit <sha> --name <label> --only <family>` (a family is `FAMILIES` in
     `evidence.py`; `rows_<family>` is generated from the table). Read `~/.cache/gnfs-evidence/<label>/combined.log`:
     the `Row evidence ·` line and one `MISMATCH`/`UNVERIFIED` line per problem row with its reason.
   - Offline decode of a pulled recording, with every control:
     `python3 verify/duvet/rowev.py summary <run dir> --build <server sha256> --family <family> --inputs target/duvet/inputs --controls`.
8. **Triage.** MISMATCH on GlideNFS: the RFC reading or the server is wrong; open a finding with the capture
   path and xid (the decoder prints them), do not change the expectation to fit. MISMATCH on Linux: add a
   deviation only after re-reading the RFC text. UNVERIFIED: a partner is missing (Linux capture, pynfs result).

## Restart, crash and lease

Rows decided only across a server restart (grace, reclaim, RECLAIM_COMPLETE, the write verifier, lost
sessions and client IDs, lease expiry) use a controlled case: `check(case, (stream, capture), nonce, peer,
build, dir, control)` in `wire/restart_rows.rs`, and a `live_ext4_<case>` test shaped like
`live_ext4_io_recovery_restart` (it runs `ext4_restart_pair`, which boots the guest with
`GLIDENFS_ROWS_RESTART=1` and gives the case a `control`).

| Step | Does | Linux nfsd | GlideNFS |
|---|---|---|---|
| `rec.restart()` | orderly stop and start | `threads` 0, `nfsd` started again (nfsdcld keeps its database) | SIGTERM, relaunch with `--recovery` |
| `rec.crash()` | unclean stop and start | as above, and nfsdcld killed with SIGKILL and restarted | SIGKILL, relaunch with `--recovery` |
| `wait_lease(rec, session, seq)` | records step `lease-time` (GETATTR of `lease_time`, which renews), then waits that lease plus 3 s | 12 s (the guest's `lease`) | 90 s (`LEASE_SECONDS`) |

Steps after `restart()` or `crash()` use a new TCP connection, in the same `client.wire` and XID sequence,
with the same step labels; `at('step')` reaches across the restart. The case must open a new session
afterwards (`setup` with the same nonce is the same client owner and verifier, so the restarted server sees
the same client). A crash here is a process kill, not a host or VM loss: do not write a row that needs
power-loss durability (D-05). Both peers keep durable state across it (ext4 `/export` with GlideNFS
recovery files; nfsdcld's database). Linux's grace is its lease (12 s), GlideNFS's is 90 s: send the
in-grace steps first, directly after the restart, and send RECLAIM_COMPLETE before any step that is not
about grace.

Rows that qualify: an RFC outcome that needs a prior boot's state, and a case a single connection cannot
reach. Constants for these rows live in the family's `<family>_rows.rs` (the table test reads them
there); the case functions live in `restart_rows.rs`. Two scenarios, each run once per family with that
family's rows attached to its steps (`Marks`, `LeaseMarks`):

- `boots` (`live_ext4_{io_recovery,state,locking}_restart`): a client holds an open and a read lock, the
  server restarts, then the client probes its old session and client id, sends everything grace refuses
  before RECLAIM_COMPLETE, reclaims the open and the lock, completes, tries a reclaim again, and the
  server then crashes. Wired: io-recovery G-10, R-15, W-27, G-14, W-08, D-04, SS-01, SS-02, SS-09, G-25;
  state ST-O11, ST-K05, ST-K11, ST-H18, ST-S26, ST-R01, ST-T13; locking LK-53 (a reclaim after
  RECLAIM_COMPLETE is NO_GRACE). READ and WRITE in grace allow both outcomes (the RFC lets a server
  serve them when safe).
- `lease` (`live_ext4_{sessions,locking,io_recovery}_lease`): no restart. A holder keeps a write lock, a
  second client has no state, a third never confirmed; the holder renews, the others wait a lease; then
  the second and third are probed, the second owner exchanges again, and a fourth client takes the
  holder's lock. Wired: sessions CL24, CL26, CL29; locking LK-51, LK-52; io-recovery SS-10, RV-01. The RFC
  lets a server keep an expired client's state, so a released client is judged by "BADSESSION at
  SEQUENCE if and only if STALE_CLIENTID at CREATE_SESSION", not by one fixed outcome.
- `grace` (`live_ext4_locking_grace`): two clients hold an open and a read lock, the server restarts, and both reclaim in the grace period: LOCKT before the client's RECLAIM_COMPLETE (LK-54), a reclaim of a lock never held (LK-56), and a write reclaim over the other client's reclaimed lock (LK-55).
- sessions SL35 (old session after a crash is BADSESSION) and SQ20 (RESTART_RECLAIM_NEEDED until
  RECLAIM_COMPLETE; a client with no state owes no reclaim, so the case opens a file first; Linux never
  sets the bit, declared as a deviation) keep their own case, `sessions`.

Not for this mechanism: anything decided on disk (D-*, power loss), by a multi-client race, or by a
second connection or principal (DS3, SL22, CL16 and CL23 need one).

## Callbacks, RPC-level calls and attributes

The decoder reads three things beyond a forechannel COMPOUND.

- **Callbacks.** The recorder is the client, so a server's callback CALL arrives on the connection it
  recorded. `Recorder::callback(step, rows)` claims the next one (waiting for it if none came), answers it as a
  client that accepts everything (`evidence.rs` `callback_reply`: CB_NULL succeeds, every CB_COMPOUND operation
  answers OK and CB_SEQUENCE echoes) and marks the rows. Callbacks that arrive while a forechannel reply is
  pending are answered in `send` and queued. Capture frames of a server-originated exchange (the CALL and the
  client's REPLY) carry bit 31 of the length word (`wirecap.BACK`); XIDs are independent in the two
  directions, so a CALL and its REPLY pair on (direction, XID). The manifest entry of a callback step has
  `"back": true`. A case that must make a peer send a CB_COMPOUND drives that peer the way it recalls: Linux
  recalls a read delegation when a second client opens the file for write (CB_RECALL), GlideNFS grants none and
  recalls session slots when another client exhausts the pool (CB_RECALL_SLOT). The second client is a driver:
  its connection is written to `driver.log`, not a `.wire` capture, and no row reads it. Callback operations
  with a layout: CB_SEQUENCE, CB_RECALL, CB_RECALL_SLOT, CB_NOTIFY_LOCK (`CB_ARGS`, `CB_RESULTS`).
- **RPC header.** `req.rpc` is `{rpcvers, prog, vers, proc, flavor, verf_flavor, minor}` of the CALL (an AUTH_SYS call also
  has `auth_sys`: `{stamp, machinename, uid, gid, gids}`, read by the callback security rows DELEG5 and DELEG7);
  `res.rpc` is the reply detail (`accept_stat`, `reject_stat`, `low`, `high`, `auth_stat`). NULL (procedure 0)
  has a void argument and result, enforced by the decoder. `req.names` lists the request's operation names. A
  check that expects a rejection or accept error names it in `rpc`; without it a rejected exchange fails the check.
  `Recorder::raw` sends any RPC message. Rows that quote RFC 5531 cannot be wired: Duvet offsets index RFC 8881.
- **Attributes.** A GETATTR result's `obj_attributes` carries `numbers` (the attribute numbers in the mask),
  `attrs` ({number: value}, layouts in `ATTRS`; supported_attrs decodes to the list of attribute numbers it
  names) and `attrs_stop` (None, or the attribute decoding stopped at). Assert `attrs_stop == None` before
  reading `attrs`.

An unknown request opcode is answered `ILLEGAL:OP_ILLEGAL` whatever number was sent (RFC 8881 §15.1.3.4): the
decoder names the request operation `OP<n>` and accepts exactly that result for it; any other result name for
an operation is a decode failure.

## Closed connections and sizes from the grant

- **Sizes.** A case sizes every large request and reply from what CREATE_SESSION granted
  (`open_session_sized` returns `Granted`; `data_fitting` fills a call to exactly `ca_maxrequestsize`,
  which counts the whole RPC call, RFC 8881 §18.36.3), never from a constant. `create_session_offering`
  offers less when a case needs a limit the server enforces itself.
- **Closed.** A server may answer a call it cannot take by closing the connection (Linux nfsd does at one
  word over the `ca_maxrequestsize` it granted, which equals its RPC layer's limit). `Recorder::call_or_closed`
  records the call and marks the row `"closed": true` in `evidence.json`, and only for a clean end of
  stream (a read that returns 0 bytes) or a reset before the first byte of the next record
  (`transport::record_or_closed`). A record cut part-way, a reply included, is a loud failure and its bytes
  stay in the capture; the lane then refuses any later step. The decoder (`wirecap.exchanges`, `Decoded`)
  accepts a reply-less call only when the manifest names its XID, it is the last frame of its capture, and no
  reply answers it anywhere; each violation rejects the case, as does `closed` on a callback or any value
  but `true`. The outcome of such an exchange is `CLOSED`, and only a check that expects it explicitly
  (`expect = ["CLOSED"]` or a `["CLOSED"]` entry of `expect_any`) accepts it; RFC 8881 requires an answer, so
  a row expects it only in a `[row.deviation.linux]`. The controls pick a manifest entry by (row, step,
  capture, direction, XID) and, besides reopening every closed row, set `closed` on every answered one,
  delete its reply (alone, and with the closed claim) and append a frame after every closed call.

## Tamper controls (automatic, every row)

`rowev.controls` mutates the recording in memory and requires each row to stop verifying, for each case
and peer: dropped capture, dropped manifest, truncated capture, wrong build hash, shifted Duvet offsets, a
row removed from the manifest, an unknown row added to the manifest, and for each row a flipped status in the
GlideNFS capture and in the Linux capture (and, for an error-set row, a status outside its set). A control a row survives raises, so a row must carry an `expect`
or `expect_any` that its last operation's status can break. The readback re-runs every control on every audit
and prints `N tamper controls red`.

## Legacy rows

COMMIT rows decided by their own readers (`evidence.py` `*_decision`) carry `legacy = "<key>"` and no `case`;
the table lists them so the family line counts all 39. A COMMIT row with a `case` is decided from the wire and
must agree with its legacy reader; disagreement leaves it unverified. Migrate a legacy row by giving it a case,
checks and a recorder step, then delete its reader: do not keep both.

## Files

`verify/duvet/{wirecap,rowev,capsynth}.py`, `test_wirecap.py`, `test_rowev.py`, `test_rowev_tables.py`;
`verify/evidence/*.toml`; `crates/verify/src/wire/{evidence,sessions_rows,commit_rows}.rs`, `crates/verify/src/wire/remainder_rows/callbacks.rs`.
