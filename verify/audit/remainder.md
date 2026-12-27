# Audit: everything the five lane audits did not cover (remainder)

Lane `remainder`. Base `origin/main` c8cbc63. Read-only audit: no builds, no
VMs, no recordings. Nothing here was executed. Every "covered" cites a test
or kernel that exists in the tree; no row is backed by a new run. Code lines
refer to this commit. RFC line numbers (`L...`) are lines of
`~/.cache/tmp/gnfs-programs/rfc/rfc8881.txt`.

Verdict: the inventory is now complete. All 68 operations in
`verify/operations.tsv` have rows in some audit (23 had none or only a
pointer), the missing ILLEGAL and procedure rows are added, and all 266
pynfs tests have a derived disposition. The audit produced six new findings
(R-1 to R-6, in 7 suspected-bug rows), 2 carried findings (SB-A2, B4) and 21
gap rows (6 are inventory additions). Nothing here is data loss or a
security hole; the two that matter are R-1 (an RFC MUST the product has
chosen not to meet) and R-2 (a legal callback reply closes the backchannel
connection).

## 1. Scope

Part A covers what the sessions, state, locking-isolation, io-recovery and
namespace audits and the COMMIT pilot do not. RFC 8881 sections read and
split: §16.1 NULL, §16.2 COMPOUND (decode, tag, minor version, illegal
opcodes, results), §2.2.1.1.1 (RPC security flavors, for R-1), §17 and §15.2
(operation designation and error table, for the optional-feature refusals),
§18.5 DELEGPURGE, §18.6 DELEGRETURN, §18.17 OPENATTR, §18.39 GET_DIR_DELEGATION,
§18.40-§18.44 (GETDEVICEINFO, GETDEVICELIST, LAYOUTCOMMIT, LAYOUTGET,
LAYOUTRETURN), §18.45 SECINFO_NO_NAME, §18.47 SET_SSV, §18.49 WANT_DELEGATION,
§18.52 ILLEGAL, §19 (CB_NULL, CB_COMPOUND), §20 (all 14 callback operations),
and the whole of §10, §11, §12 and §13 as classified, per-subsection rows.
XDR: the COMPOUND4args/res, CB_COMPOUND4args/res, secinfo_style4, CB_SEQUENCE
and CB_RECALL_SLOT definitions. Errata: none verified (RFC 8881 errata 7324
and 7386 do not touch these sections; the network was not used). Updating
RFCs: RFC 8178 (minor-version rules) adds one descriptive row (KW03); RFC
8434 (pNFS layouts) is inapplicable, four keyword lines in KW04.

Part B maps the 266 pinned pynfs tests (`verify/pynfs.tsv`, `verify/suite.md`)
to a disposition, to audit rows and to a justification.

Not covered: the semantics of the REQUIRED attributes outside the rows above
(namespace lane), the lock stateid and share-table rules (locking lane), and
the recovery protocol (io-recovery lane). Rows for those are pointers to the
canonical row. `verify/duvet/audit.py` was not run (it runs `cargo install
duvet` and curl); keyword lines were extracted by regex over the pinned text.

Method for the large inapplicable sections. §10, §11, §12, §13, §18.40-18.44
and the callback operations that are never sent hold 333 keyword lines,
all of which are unreachable on GlideNFS because the capability that gates
them is absent. One row per keyworded subsection (DA, MA, PA, LA, CA
prefixes) lists every keyword line number, a first-line quote, the keyword
mix and a party count; the party column is a regex heuristic (a "client" or
"requester" in the sentence before the keyword makes it C). The row is
**not** split sentence by sentence: if a capability is ever added, that
section must be re-split first. The gate that makes them inapplicable is
split fully, in the DG, PN, MS and CB rows, and every gate row names its test.

Production surfaces and capabilities cited by dispositions (code, not docs):
minor version 1 only (`nfs.rs:54`); legal opcodes 3..=58, v4.0-only ops
20/30/35/36/39 NOTSUPP, everything else OP_ILLEGAL (`nfs.rs:30-37`);
EXCHANGE_ID answers SP4_NONE and `NON_PNFS` only (`session.rs:42,430,439`);
no delegation or layout ever granted, OPEN returns NONE or NONE_EXT
(`volume.rs:864-870`); rflags always 0x24 (`volume.rs:864`); ops 7, 8, 19,
46-51 and 56 hit the default arm and return NOTSUPP (`volume.rs:666`);
supported attributes have no fs_locations, ACL, pNFS or change_policy bits
(`volume/attrs.rs:149-155`); the server sends only CB_NULL and a
CB_COMPOUND of CB_SEQUENCE plus CB_RECALL_SLOT (`session/callback/recall.rs:248-270`);
RPC flavors AUTH_SYS, plus krb5i behind the `krb5i` cargo feature
(`rpc.rs:155-190`, `rpc/krb5i.rs:329-331`, `Cargo.toml:13-14`).

Check shorthand used in the tables: **OPS** `operation_support`
(`crates/verify/src/wire/conformance/optional.rs:83`, sends ops 7, 8, 19, 46-51,
56 and the v4.0 ops inside a session and requires NOTSUPP from GlideNFS, with
Linux's differing statuses recorded); **LAY** `layouts` (`layouts.rs:20`, 18
uncached pNFS requests, each followed by PUTROOTFH to prove the stop);
**DECL** `declines` (`declines.rs:85`, OPEN want flags and the MDS hint);
**DLG** `delegation.rs:167`; **BCK** `crates/verify/src/wire/backchannel.rs:20`
(CB_NULL transport probes); **RCL** `wire/backchannel/recall.rs:129` (the
recall compound seen by a trace client); **RUT** the unit tests in
`session/callback/recall.rs:386-570`; **MAND**
`nfs/tests.rs:815 mandatory_errors_survive_an_uncached_retry`; **SSV**
`nfs/tests.rs:841 set_ssv_requires_negotiated_state_protection`; **COD**
the hegel properties in `crates/glidenfs/tests/properties/codec.rs`.

## 2. Operation coverage map (Part A)

"Before" is the state on origin/main c8cbc63 (the five audits plus the
pilot); "after" includes this file. Uncovered or pointer-only before: **23 of
68**; after: **0**. The six items at the end are not in operations.tsv at
all (INV01-INV06 propose the additions).

| operation | no. | RFC § | before | covering audit and rows | after |
| --- | ---: | --- | --- | --- | --- |
| ACCESS | 3 | §18.1 | covered | namespace NR | covered |
| BACKCHANNEL_CTL | 40 | §18.33 | covered | sessions DS | covered |
| BIND_CONN_TO_SESSION | 41 | §18.34 | covered | sessions SS | covered |
| CLOSE | 4 | §18.2 | covered | state ST-H | covered |
| COMMIT | 5 | §18.3 | covered | io-recovery + COMMIT pilot D, protocol.md "COMMIT obligations" | covered |
| CREATE | 6 | §18.4 | covered | namespace NC | covered |
| CREATE_SESSION | 43 | §18.36 | covered | sessions CS | covered |
| DELEGPURGE | 7 | §18.5 | pointer-only | remainder DG03-DG05 | covered |
| DELEGRETURN | 8 | §18.6 | pointer-only | remainder DG06, DG07 | covered |
| DESTROY_CLIENTID | 57 | §18.50 | covered | sessions CL | covered |
| DESTROY_SESSION | 44 | §18.37 | covered | sessions DS | covered |
| EXCHANGE_ID | 42 | §18.35 | covered | sessions CL | covered |
| FREE_STATEID | 45 | §18.38 | covered | state ST-F | covered |
| GETATTR | 9 | §18.7 | covered | namespace NA | covered |
| GETDEVICEINFO | 47 | §18.40 | uncovered | remainder PN06, LA | covered |
| GETDEVICELIST | 48 | §18.41 | uncovered | remainder PN07, LA | covered |
| GETFH | 10 | §18.8 | covered | namespace NF | covered |
| GET_DIR_DELEGATION | 46 | §18.39 | pointer-only | remainder DG08, DG09 | covered |
| LAYOUTCOMMIT | 49 | §18.42 | uncovered | remainder PN08, LA | covered |
| LAYOUTGET | 50 | §18.43 | uncovered | remainder PN09, LA | covered |
| LAYOUTRETURN | 51 | §18.44 | uncovered | remainder PN10, LA | covered |
| LINK | 11 | §18.9 | covered | namespace NC | covered |
| LOCK | 12 | §18.10 | covered | locking-isolation LK | covered |
| LOCKT | 13 | §18.11 | covered | locking-isolation LK | covered |
| LOCKU | 14 | §18.12 | covered | locking-isolation LK | covered |
| LOOKUP | 15 | §18.13 | covered | namespace NL | covered |
| LOOKUPP | 16 | §18.14 | covered | namespace NL | covered |
| NVERIFY | 17 | §18.15 | covered | namespace NV | covered |
| OPEN | 18 | §18.16 | covered | state ST-O | covered |
| OPENATTR | 19 | §18.17 | pointer-only | remainder OA01-OA04 | covered |
| OPEN_CONFIRM | 20 | v4.0 only (§17 MNI) | covered | state ST-X01 (+ remainder IL04) | covered |
| OPEN_DOWNGRADE | 21 | §18.18 | covered | state ST-D | covered |
| PUTFH | 22 | §18.19 | covered | namespace NF | covered |
| PUTPUBFH | 23 | §18.20 | covered | namespace NF | covered |
| PUTROOTFH | 24 | §18.21 | covered | namespace NF | covered |
| READ | 25 | §18.22 | covered | io-recovery R | covered |
| READDIR | 26 | §18.23 | covered | namespace NR | covered |
| READLINK | 27 | §18.24 | covered | namespace NR | covered |
| RECLAIM_COMPLETE | 58 | §18.51 | covered | state ST-K | covered |
| RELEASE_LOCKOWNER | 39 | v4.0 only (§17 MNI) | covered | locking-isolation LK-49 | covered |
| REMOVE | 28 | §18.25 | covered | namespace NC | covered |
| RENAME | 29 | §18.26 | covered | namespace NC | covered |
| RENEW | 30 | v4.0 only (§17 MNI) | covered | state ST-X01 | covered |
| RESTOREFH | 31 | §18.27 | covered | namespace NF | covered |
| SAVEFH | 32 | §18.28 | covered | namespace NF | covered |
| SECINFO | 33 | §18.29 | covered | locking-isolation TI-09 | covered |
| SECINFO_NO_NAME | 52 | §18.45,13.12 | pointer-only | remainder SN01-SN08 | covered |
| SEQUENCE | 53 | §18.46 | covered | sessions SQ, SL | covered |
| SETATTR | 34 | §18.30 | covered | namespace NA | covered |
| SETCLIENTID | 35 | v4.0 only (§17 MNI) | covered | state ST-X01 | covered |
| SETCLIENTID_CONFIRM | 36 | v4.0 only (§17 MNI) | covered | state ST-X01 | covered |
| SET_SSV | 54 | §18.47 | uncovered | remainder SS01-SS04 | covered |
| TEST_STATEID | 55 | §18.48 | covered | state ST-F, LK-48 | covered |
| VERIFY | 37 | §18.31 | covered | namespace NV | covered |
| WANT_DELEGATION | 56 | §18.49 | pointer-only | remainder DG10, DG11 | covered |
| WRITE | 38 | §18.32 | covered | io-recovery W | covered |
| CB_GETATTR | 3 | §20.1 | uncovered | remainder CA (§20.1), DA05 | covered |
| CB_LAYOUTRECALL | 5 | §20.3 | uncovered | remainder CA (§20.3), PN11 | covered |
| CB_NOTIFY | 6 | §20.4 | uncovered | remainder CA (§20.4) | covered |
| CB_NOTIFY_DEVICEID | 14 | §20.12 | uncovered | remainder CA (§20.12), PN11 | covered |
| CB_NOTIFY_LOCK | 13 | §20.11 | covered | locking-isolation LK-57, LK-58 (+ remainder CB22-CB24) | covered |
| CB_PUSH_DELEG | 7 | §20.5 | uncovered | remainder CA (§20.5) | covered |
| CB_RECALL | 4 | §20.2 | uncovered | remainder CB26, CA (§20.2) | covered |
| CB_RECALL_ANY | 8 | §20.6 | uncovered | remainder CA (§20.6) | covered |
| CB_RECALL_SLOT | 10 | §20.8 | uncovered | remainder CB18-CB21 | covered |
| CB_RECALLABLE_OBJ_AVAIL | 9 | §20.7 | uncovered | remainder CA (§20.7) | covered |
| CB_SEQUENCE | 11 | §20.9 | uncovered | remainder CB09-CB17 | covered |
| CB_WANTS_CANCELLED | 12 | §20.10 | uncovered | remainder CA (§20.10) | covered |
| ILLEGAL (op 10044) | - | §18.52 | not in operations.tsv | remainder IL01-IL07, INV01 | covered |
| CB_ILLEGAL (op 10044) | - | §20.13 | not in operations.tsv | remainder CB25, INV02 | covered |
| NULL (proc 0) | - | §16.1 | not in operations.tsv | remainder RC01, RC02, INV03 | covered |
| COMPOUND (proc 1) | - | §16.2 | not in operations.tsv | remainder RC03-RC21, INV04 | covered |
| CB_NULL (cb proc 0) | - | §19.1 | not in operations.tsv | remainder CB01, CB02, INV05 | covered |
| CB_COMPOUND (cb proc 1) | - | §19.2 | not in operations.tsv | remainder CB03-CB08, INV06 | covered |

## 3. Obligation table

Columns as in the other audits: id; RFC section and short quote; keyword (u
= unkeyed); party (S server, C client); disposition (A applicable, client-only,
N inapplicable, with the capability cited from code); production path;
existing independent check; Linux or real-client comparison needed (y/n);
proof candidate; status (covered, gap, suspected-bug). Canonical rows of
the other audits are cited by id; this file does not restate them. For
inapplicable rows "covered" means the refusal that gates the section is
checked (the gate rows say by which test).

Rows: 202. By disposition: applicable 91, client-only 28, inapplicable 79, non-normative 4. By status: covered 172, gap 21, suspected-bug 9.
Totals combine both groups below: 121 hand-split rows (RC, SN, OA, IL, SS, DG,
CB, PN, MS, KW, RS, INV) and 81 section rows (DA, MA, PA, LA, CA).

### RC: COMPOUND, NULL and RPC envelope (§16.1, §16.2, RFC 5531 as used by §2.2)

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| RC01 | §16.1 NULL "SHOULD ensure that no unnecessary work is done in servicing this procedure" | SHOULD | S | A: NULL is proc 0 of program 100003 v4 | rpc.rs:192-204 (AUTH_NONE allowed only for proc 0, rpc.rs:172-190) | none (no check bounds the work done by NULL) | n | - | covered: rpc.rs `null_procedure::null_takes_and_returns_nothing` Evidence: n/a, server work done, not wire-observable. |
| RC02 | §16.1 NULL has "void" argument and result | u | S | A | rpc.rs:192-204 | none direct; every pynfs run starts a connection but no NULL assertion | n | - | covered: rpc.rs `null_procedure::null_takes_and_returns_nothing` |
| RC03 | §16.2.3 "unsupported minorversion: MUST return NFS4ERR_MINOR_VERS_MISMATCH and a zero-length resultdata array" | MUST | S | A: only minor 1 (nfs.rs:54) | nfs.rs:54-56 | COD `compound_tag_round_trips` (codec.rs:28); pynfs COMP4a/COMP4b (errors profile, suite.md); v4.2 runs stop at EXCHANGE_ID with MINOR_VERS_MISMATCH (results.md "Pinned profiles") | n | - | covered |
| RC04 | §16.2.3 "MINOR_VERS_MISMATCH takes precedence over all other errors" | u | S | A | nfs.rs:45 and :48 read the tag (max 1024) and the count word before the minor test at :54 | none | y | - | fixed/covered: nfs/tests/remainder.rs `minor_version_mismatch_precedes_every_decode_error` |
| RC05 | §16.2.3 "If the results array length is non-zero, this status must be equivalent to the status of the last operation executed" | u (lower-case "must") | S | A | nfs.rs:80-84; kernel reply.rs:76-106 `finish_operation` | Verus kernel `glidenfs_kernels::reply` proofs; pynfs errors profile | n | reply kernel (exists) | covered Evidence: recorded as a row (remainder table, `stop-after-failure` and `compound-all-ok`): COMPOUND status equals the last result's status; the controls flip the COMPOUND status alone and the row must stop verifying. |
| RC06 | §16.2.3 "continues until there are no more operations or one has a status other than NFS4_OK" | u | S | A | nfs.rs:198-280 + reply.rs:76-106 (only SETATTR and denied LOCK/LOCKT keep an error body) | Verus kernel; pynfs SEQ9c/SEQ9d (errors) | n | reply kernel | covered Evidence: recorded as a row (remainder table, `stop-after-failure`: SEQUENCE, PUTROOTFH, LOOKUP of an absent name, GETFH answers three results, the third NOENT, none for GETFH; `compound-all-ok`: every operation answers). |
| RC07 | §16.2.3 "opcode below OP_ACCESS or above the last legal: response encodes OP_ILLEGAL, ILLEGAL status NFS4ERR_OP_ILLEGAL, COMPOUND status NFS4ERR_OP_ILLEGAL" | u (prose "will") | S | A: legal ops are 3..=58 (nfs.rs:33) | nfs.rs:32-37 | MAND `mandatory_errors_survive_an_uncached_retry` (nfs/tests.rs:815, ops 59 and 10044); pynfs COMP5 (xdr profile, accepts GARBAGE_ARGS or OP_ILLEGAL) | y | - | covered |
| RC08 | §16.2.3 "operation 2 with minorversion 0 returns OP_ILLEGAL; with an unsupported non-zero minor MINOR_VERS_MISMATCH" | u | S | A: op 2 and ops 0-1 fall in the `Ok(_)` arm | nfs.rs:34, nfs.rs:54 | none for op 0, 1 or 2 (MAND uses 59 and 10044 only) | n | - | covered: nfs/tests/remainder.rs `undefined_and_illegal_opcodes_answer_op_illegal`. Recorded: minor versions 0 and 2 answer MINOR_VERS_MISMATCH on both peers (neither serves minor 0, and the sentence ranks that error first); operation 2 in minor version 1 answers OP_ILLEGAL. |
| RC09 | §16.2.3 "the value of tag in the response SHOULD be the same value as provided in the request" | SHOULD | S | A | nfs.rs:48-52 echoes before any check, including the minor and UTF-8 failures | COD `compound_tag_round_trips` (codec.rs:28); pynfs COMP2 (smoke) | n | - | covered Evidence: recorded (remainder table, `tag-echo`: a nine-byte request tag, the reply tag asserted equal). |
| RC10 | §16.2.3 Table 15 "NFS4ERR_INVAL: the tag argument is not in UTF-8 encoding" | u | S | A | nfs.rs:58-60, before SEQUENCE admission | COD `non_utf8_tag_is_rejected_as_inval` (codec.rs:53); pynfs COMP3 (utf8 profile) -> namespace NL-04 | n | - | covered |
| RC11 | §16.2.3 Table 15 "NFS4ERR_BADCHAR: tag has a character the replier does not support" | u | S | N: every UTF-8 tag is accepted (nfs.rs:58), so BADCHAR is never produced | nfs.rs:58-60 | COD `compound_tag_round_trips` (arbitrary UTF-8 round-trips) | n | - | covered; independent (lin2c): `crates/glidenfs/src/nfs/tests/independent_c.rs::rc_11_15_tags_are_echoed_or_refused_with_badchar` Evidence: n/a, the RFC has no sentence for the expectation (implementation limit or decoder invariant), so there is nothing to quote. |
| RC12 | §16.2.3 decode errors: "one-pass decode returns the RPC XDR decode error; two-pass returns NFS4ERR_BADXDR" | u | S | A: header errors give accepted GARBAGE_ARGS (rpc.rs:142-145); operation arguments give BADXDR | rpc.rs:142-145; nfs.rs:167-282 | COD `undecodable_arguments_get_a_typed_reply` (codec.rs:225); pynfs COMP5 | n | - | covered Evidence: recorded (remainder table, `args-cut-short`: SEQUENCE, PUTROOTFH, READ whose arguments end after the stateid, on slot 1; both peers answer READ BADXDR after the operations before it; the opcode-word cut is IL07). The one-pass decode error of the RFC (GARBAGE_ARGS) is the header case: RC15. |
| RC13 | §16.2.3 decode: bytes after the final operation are an XDR error (argarray length is fixed by the count). §15.1.1.1 BADXDR: "The arguments for this operation do not match those specified in the XDR definition." The leftover bytes are the last operation's, so it answers BADXDR unexecuted; §16.2.3 "The server continues this process until there are no more operations to be executed or until one of the operations has a status value other than NFS4_OK." runs the ones before it | u | S | A | nfs/decode.rs `request`: after the loop `x.end()` failing replaces the last slot with `Op::Refused` BADXDR; ops 0..n-2 run, op n-1 is the last result | COD nfs/tests/decode.rs `bytes_after_the_last_operation_fail_that_operation`, `a_trailing_word_after_three_operations_fails_the_third`, `a_malformed_first_operation_is_the_only_result` (lone EXCHANGE_ID plus a word: 1 result), `every_operation_decodes_completely_or_answers_badxdr`, `an_unreadable_header_or_opcode_has_no_result` | n | - | fixed/covered R-4 revised again (12-20) Evidence: recorded (remainder table, `trailing-bytes`: SEQUENCE, PUTROOTFH, GETFH and four bytes more, on slot 2). GlideNFS answers GETFH BADXDR (R-4 revised, lead decision); Linux nfsd never checks for bytes after the last operation and runs the COMPOUND, declared as a reference deviation. Open decision for the lead: the RFC has no sentence that names trailing bytes, only §15.1.1.1 on arguments that do not match the XDR definition. |
| RC14 | §16.2.3 count == 0: an empty argarray is a valid COMPOUND returning NFS4_OK | u | S | A | nfs.rs:61-62 | pynfs COMP1 (smoke) | n | - | covered Evidence: recorded (remainder table, `empty-compound`: count 0, status OK, zero results). §16.2.3 has no sentence for an empty argarray; the expectation follows from "until one of the operations has a status value other than NFS4_OK" (none ran). Both peers agree. |
| RC15 | §16.2.3 "tag > 1024 bytes": XDR `utf8str_cs` has no limit; GlideNFS limits tags to 1024 | u | S | A (implementation limit) | nfs.rs:45 `x.opaque(1024)` returns BADXDR -> GARBAGE_ARGS | none | n | - | fixed/covered: nfs/tests/remainder.rs `minor_version_mismatch_precedes_every_decode_error` Evidence: recorded (remainder table, `tag-too-long`: a 1,025-byte tag). The RFC spans are §16.2.3 "the server may find that it does not have the available resources" and the one-pass "RPC XDR decode error"; the 1,024-byte limit is a server choice and the refusal is RPC GARBAGE_ARGS (the row asserts the accept status and the tag length). Both peers refuse it that way. |
| RC16 | §16.2.3 resource limits: TOO_MANY_OPS, REQ_TOO_BIG, REP_TOO_BIG, REP_TOO_BIG_TO_CACHE | u | S | A | pointer: commit-family rows operations, request_over, response_over, cache_over (§2.10.6.4, §18.36.3) | see canonical rows | y | - | covered (canonical) Evidence: pointer re-checked, ends in rows with recorded evidence: commit family `operations` (TOO_MANY_OPS, wire), `request_over` (REQ_TOO_BIG), `response_over` (REP_TOO_BIG) and `cache_over` (REP_TOO_BIG_TO_CACHE), all verified against Linux and GlideNFS in the commit family. |
| RC17 | §16.2.3.1.1 current and saved filehandle rules | u | S | A | pointer: canonical namespace NF-01..NF-30 | see canonical rows | n | - | covered (canonical) Evidence: n/a, pointer to the canonical row of another family. |
| RC18 | §16.2.3.1.2 "If an operation returns a stateid, it MUST set the current stateid ... MUST NOT be changed" (3 keywords L20853-20858) and L20916 "(0,0) READ: server MUST return" | MUST | S | A | remainder row `read-current-stateid-unset`; locking-isolation current-stateid rows | see canonical rows | n | stateid kernel (exists) | covered (canonical) Evidence: recorded (remainder table, `read-current-stateid-unset`: LOOKUP to a regular file, then READ with stateid (1, 0) answers BAD_STATEID, §16.2.3.1.2 Figure 6). The sentence that an operation which returns a stateid sets the current stateid is locking-isolation row LK-41 (a stateid returned by one operation is the current stateid of the next). |
| RC19 | RFC 5531 §9: RPC version != 2 -> RPC_MISMATCH (2,2); unknown program -> PROG_UNAVAIL; wrong version -> PROG_MISMATCH (4,4); unknown procedure -> PROC_UNAVAIL | u | S | A | rpc.rs:151-206 | COD `call_header_gets_the_rfc_5531_answer` (codec.rs:185) | n | - | covered Evidence: n/a, the rule is RFC 5531 §9 and Duvet offsets index RFC 8881 only, so the row cannot carry an offset; wirecap now decodes RPC rejections (test_wirecap `Rpc`). |
| RC20 | RFC 5531 §9: bad verifier -> AUTH_ERROR BADVERF; unsupported flavor -> BADCRED | u | S | A: AUTH_SYS only, plus krb5i behind the `krb5i` feature | rpc.rs:155-190 | COD `call_header_gets_the_rfc_5531_answer` (flavor arm); verify/kerberos.md for krb5i | n | - | covered; independent (lin2c): `crates/glidenfs/tests/rpc_rfc/main.rs::rc_20_an_unsupported_credential_flavor_is_denied_with_auth_error` Evidence: n/a, the rule is RFC 5531 §9 and Duvet offsets index RFC 8881 only, so the row cannot carry an offset; wirecap now decodes RPC rejections (test_wirecap `Rpc`). |
| RC21 | RFC 5531 §11 record marking: oversized records close the connection; fragments equal whole records | u | S | A | rpc.rs record reader | COD `oversized_records_close_the_connection` (codec.rs:254), `fragmented_record_equals_whole_record` (codec.rs:131) | n | - | covered Evidence: n/a, the capture stores reassembled RPC messages without record-marking fragment headers and a closed connection leaves no frame; the rule is RFC 5531 §11, outside the RFC 8881 offsets. |
| RC22 | §2.2.1.1.1.1 "NFSv4.1 servers MUST support RPCSEC_GSS integrity, authentication and privacy" and §2.2.1.1.1.2.1 "the server MUST support krb5, krb5i and krb5p" | MUST | S | A: krb5i only, behind cargo feature `krb5i` (Cargo.toml:13-14); service krb5 and krb5p are AUTH_TOOWEAK | rpc/krb5i.rs:329-331 | none (verify/kerberos.md exercises krb5i only; protocol.md:1054 lists krb5 and krb5p as open) | y | - | closed (decision): krb5 (authentication only) is refused by default on purpose; a per-export `--krb5-services` list can enable it (R-1) Evidence: n/a, decision row (RPCSEC_GSS flavors), below COMPOUND. |

### SN: SECINFO_NO_NAME (§18.45, op 52)

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SN01 | §18.45.3 "two styles ... CURRENT_FH queries the current filehandle, PARENT the parent" | u | S | A: ops 33 and 52 share one arm | volume.rs:571-609 | pynfs SECNN1 (normal); locking-isolation TI-09 (canonical for the flavor list) | y | - | covered |
| SN02 | §18.45.3 "PARENT with a current filehandle that has no parent: NFS4ERR_NOENT" (the pseudo-root) | MUST | S | A | volume.rs:508-511 (`parent()` on the pseudo handle) | pynfs SECNN3 (normal) | y | - | covered |
| SN03 | §18.45.3 PARENT of an export root yields the pseudo-root's security | u | S | A | volume.rs:512-514 | pynfs SECNN4 (normal) | y | - | covered Evidence: recorded (remainder table, `secinfo-parent-of-export-root`: PUTROOTFH, LOOKUP v000, SECINFO_NO_NAME PARENT answers OK with at least one flavor). `v000` is the fixture's export root under the pseudo-root, so no second export was needed. |
| SN04 | §18.45.3 "SECINFO_NO_NAME consumes the current filehandle on NFS4_OK" (§18.45.2 `CURRENTFH: consumed if status is NFS4_OK`) | u | S | A | volume.rs:607-608 sets current and state to None | pynfs SECNN2 (GETFH after SECINFO_NO_NAME -> NOFILEHANDLE) | n | - | covered |
| SN05 | §18.45.3 PARENT with a non-directory current filehandle: NFS4ERR_NOTDIR (symlink too: SYMLINK is listed for LOOKUPP only) | u | S | A | volume.rs:586-594 and 519-524 | none | y | - | covered: nfs/tests/remainder.rs `secinfo_no_name_filehandle_rules` Evidence: recorded (remainder table, `secinfo-parent-of-file`: LOOKUP v000, d000, data, then SECINFO_NO_NAME PARENT answers NOTDIR; the handle comes from LOOKUP, no OPEN needed). |
| SN06 | §18.45.1 `secinfo_style4` is an XDR enum {0,1}; any other value is a decode error | u | S | A | volume.rs:595 `_ => Err(INVAL)` (BADXDR expected, same shape as sessions S-7) | none | n | - | fixed/covered: nfs/tests/remainder.rs `secinfo_no_name_with_an_undefined_style_is_badxdr` |
| SN07 | §18.45.3 / §18.29: reply lists AUTH_SYS or krb5i (RPCSEC_GSS, OID 1.2.840.113554.1.2.2, default QOP, integrity) | u | S | A | volume.rs:596-606 | locking-isolation TI-09 (canonical); verify/kerberos.md | y | - | covered (canonical) Evidence: n/a, pointer to the canonical row of another family. |
| SN08 | §18.45 current filehandle absent -> NFS4ERR_NOFILEHANDLE | u | S | A | volume.rs:584 `self.handle()?` | pynfs SECNN1 does not assert this | n | - | covered: nfs/tests/remainder.rs `secinfo_no_name_filehandle_rules` Evidence: recorded (remainder table, `secinfo-no-filehandle`: SEQUENCE then SECINFO_NO_NAME with no filehandle answers NOFILEHANDLE; span §15.1.2.5). |

### OA: OPENATTR (§18.17, op 19) and named attributes

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OA01 | §18.17.3 server without named attributes: "NFS4ERR_NOTSUPP" (§15.2 lists it for OPENATTR) | u | S | A: no named attributes | volume.rs:666 default arm; attrs.rs:265 reports named_attr (7) = false | OPS (optional.rs:83, op 19, Linux also NOTSUPP) | n | - | covered |
| OA02 | §5.8.1.8 named_attr REQUIRED attribute must be FALSE when OPENATTR is NOTSUPP | u | S | A | attrs.rs:265 `7/11 => out.word(0)` | namespace NA rows (canonical for attribute values); no OPENATTR-coupled check | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/attrs.rs::at_named_attr_is_false_while_openattr_is_not_supported` (named_attr is attribute 7; the row's id 11 is rdattr_error) |
| OA03 | §18.17.3 "named attributes or a named attribute directory MUST NOT have their own named attributes" | MUST | S | N: no named attributes exist | - | - | n | - | covered (inapplicable) Evidence: n/a, inapplicable (capability absent). |
| OA04 | §18.16.3 OPEN with createattrs on a named-attribute directory | u | S | pointer: canonical state ST-O04 | volume.rs:670-730 | see ST-O04 | n | - | covered (canonical) Evidence: n/a, pointer to the canonical row of another family. |

### IL: ILLEGAL (§18.52, op 10044) and unknown operations

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| IL01 | §18.52.3 "The status field of ILLEGAL4res MUST be set to NFS4ERR_OP_ILLEGAL" | MUST | S | A | nfs.rs:34 | MAND (nfs/tests.rs:815, op 10044 and 59) | n | - | covered |
| IL02 | §15.1.3.4 NFS4ERR_OP_ILLEGAL: the result encodes OP_ILLEGAL, never the unknown opcode | u | S | A | nfs.rs:34 (`10044` written as the opcode) | MAND (reads expected_op 10044) | n | - | covered |
| IL03 | §18.52 ILLEGAL as the first operation, no SEQUENCE: the result is OP_ILLEGAL, not OP_NOT_IN_SESSION (§16.2.3 decodes opcodes before session rules) | u | S | A | nfs.rs:67 `valid.and_then(first)` | pynfs COMP5 sends within a session (not verified without a session) | y | - | covered: crates/glidenfs/src/nfs/tests/remainder.rs::undefined_and_illegal_opcodes_answer_op_illegal (first op without SEQUENCE answers OP_ILLEGAL) |
| IL04 | §17 ops marked MNI (20, 30, 35, 36, 39) "MUST NOT implement" in 4.1: NOTSUPP | u | S | A | nfs.rs:31 | MAND (nfs/tests.rs:815); state ST-X01 canonical | n | - | covered (canonical) |
| IL05 | §2.10.6.1.3 the mandatory errors for ILLEGAL and unsupported ops survive an uncached retry (RETRY_UNCACHED_REP position 2) | MUST | S | A | nfs.rs:117-125 | MAND (replays the request twice and compares bytes) | n | - | covered Evidence: n/a, needs the cached-reply state of a prior SEQUENCE, covered by the sessions family. |
| IL06 | §15.1.3.4 pre-parse alternative: "an RPC-level XDR error may be returned" for an illegal opcode | MAY | S | A: GlideNFS chooses the OP_ILLEGAL encoding | nfs.rs:34 | pynfs COMP5 accepts either | n | - | covered; independent (lin2c): `crates/glidenfs/src/nfs/tests/independent_c.rs::il_06_an_illegal_opcode_stops_the_compound_with_op_illegal` |
| IL07 | §17 / §15.2: truncated opcode word (request ends inside the op array) -> NFS4ERR_BADXDR | u | S | A | nfs.rs:35 `Err(e) => (10044, Err(e))` | COD `undecodable_arguments_get_a_typed_reply` | n | - | covered Evidence: n/a, the request is malformed XDR (truncated or trailing bytes) and wirecap rejects an undecodable call. |

### SS: SET_SSV (§18.47, op 54) and state protection leftovers

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SS01 | §18.47.3 "SET_SSV MUST be preceded by a SEQUENCE in the same COMPOUND" | MUST | S | A | nfs.rs:162 (OP_NOT_IN_SESSION for any non-SEQUENCE first op) | pynfs SEQ11 (normal) covers the rule for arbitrary ops; none specific to op 54 | n | - | covered: nfs/tests/remainder.rs `set_ssv_without_sequence_is_op_not_in_session` |
| SS02 | §18.47.3 "It MUST NOT be used if the client did not opt for SP4_SSV; INVAL" | MUST | S | A: SP4_NONE only | nfs.rs:234-239 | SSV (nfs/tests.rs:841 `set_ssv_requires_negotiated_state_protection`, replays status 22) | y | - | covered |
| SS03 | §18.47.3 remaining rules (digest verification, SSV version, ssa_ssv length, privacy) | MUST/SHOULD | S/C | N: no SP4_SSV, so the digest, SSV rotation and GSS mechanism rules cannot be reached | session.rs:430 (EXCHANGE_ID answers SP4_NONE) | - | n | - | covered (inapplicable) Evidence: n/a, inapplicable (capability absent). |
| SS04 | §15.2 SET_SSV error list does not list NOTSUPP; INVAL is the SP4_NONE answer | u | S | A | nfs.rs:234-239 returns INVAL after consuming both opaques | SSV | n | - | covered Evidence: n/a, the same observation as SS02. |

### DG: delegations (§10, §18.5, §18.6, §18.39, §18.49) -- refusal side

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| DG01 | §10.2 "clients MUST NOT assume that a delegation will be granted" (L9445) | MUST | C | client-only | - | - | n | - | covered (client-only) Evidence: n/a, client-only. |
| DG02 | §10 / §18.16.3 server grants no delegation: OPEN returns OPEN_DELEGATE_NONE or NONE_EXT with a reason | u | S | A: no delegation is ever granted | volume.rs:864-870 | DECL (declines.rs:85), DLG (delegation.rs:167), `refusals_require_the_expected_union_arm_and_reason` (declines.rs:165) | y | - | covered. Recorded: OPEN with WANT_READ_DELEG never answers OPEN_DELEGATE_NONE (§18.16.3): GlideNFS returns NONE_EXT, Linux grants a delegation. |
| DG03 | §18.5.3 "The server MAY support DELEGPURGE, but if it does not, it MUST NOT support CLAIM_DELEGATE_PREV and MUST NOT support CLAIM_DELEG_PREV_FH" (L21803) | MUST | S | A: DELEGPURGE is NOTSUPP | volume.rs:666 (op 7), volume.rs (claims 3 and 6: NO_GRACE after the GRACE gate) | OPS covers op 7; no check opens with claim 3 or 6 after RECLAIM_COMPLETE | y | - | covered: nfs/tests/remainder.rs `previous_delegation_claims_are_refused_as_no_grace` (state-gaps lead decision: NO_GRACE, not NOTSUPP, which 15.2 omits from OPEN; needs-recording) |
| DG04 | §18.5 DELEGPURGE: NFS4ERR_NOTSUPP for a server without delegations (§15.2 lists it) | u | S | A | volume.rs:666 | OPS (optional.rs:83, op 7, Linux also NOTSUPP) | n | - | covered |
| DG05 | §18.5.3 "server MUST ignore the clientid field and derive it from the session" (L21785-21786) | MUST | S | N: op is NOTSUPP | - | - | n | - | covered (inapplicable) Evidence: n/a, inapplicable (capability absent). |
| DG06 | §18.6 DELEGRETURN: NOTSUPP is a listed error; the stateid forms (special, old, bad) are unreachable | u | S | A | volume.rs:666 (op 8) | OPS: GlideNFS NOTSUPP, Linux returns 10025 (BAD_STATEID) | y | - | covered |
| DG07 | §18.6.3 "MAY require the same principal/flavor/GSS mechanism" via BIND_PRINC_STATEID (L21831, L21835) | MAY | S | N: no delegation stateid exists | - | - | n | - | covered (inapplicable) Evidence: n/a, inapplicable (capability absent). |
| DG08 | §18.39 GET_DIR_DELEGATION optional: NOTSUPP is listed (§15.2); GDD4_UNAVAIL is the alternative refusal | u | S | A | volume.rs:666 (op 46) | OPS (Linux returns OK with unavailable) | y | - | covered |
| DG09 | §18.39.3 7 keywords (L26792-26888): notification bitmaps, conflict recall, WRONGSEC | MUST/SHOULD | S/C | N: no directory delegation | - | - | n | - | covered (inapplicable) Evidence: n/a, inapplicable (capability absent). |
| DG10 | §18.49 WANT_DELEGATION optional: NOTSUPP | u | S | A | volume.rs:666 (op 56) | OPS (optional.rs:83, op 56) | y | - | covered |
| DG11 | §18.49.3 10 keywords (L28494-28562): wda_want flags, NONE_EXT arms, NFS4ERR_INVAL for conflicting flags | MUST/SHOULD | S/C | N: op is NOTSUPP; the same flag arms are implemented in OPEN | - | OPEN arms: DECL | n | - | covered (inapplicable) Evidence: n/a, inapplicable (capability absent). |
| DG12 | §18.16.3 OPEN want flags, WND4_* reasons, DELEG_ALREADY_WANTED | MUST | S | pointer: canonical state ST-O21..ST-O25 | volume.rs:682, 866-870 | DECL | y | - | covered (canonical) Evidence: n/a, pointer to the canonical row of another family. |
| DG13 | §18.16.3 CLAIM_PREVIOUS with a delegation type: RECLAIM_BAD | MUST | S | pointer: canonical state ST-O13 | volume.rs:700 | see ST-O13 | n | - | covered (canonical) Evidence: n/a, pointer to the canonical row of another family. |
| DG14 | §18.16.3 unsupported claim types 2, 3, 5, 6 answer NOTSUPP only after RECLAIM_COMPLETE; before it they answer GRACE | u | S | pointer: canonical state B4 | volume.rs:691, 727-728 | none | n | - | covered: crates/glidenfs/src/nfs/tests/volume/open.rs::open_claim_types_follow_18_16_3 (delegation claims: GRACE before RECLAIM_COMPLETE, NO_GRACE after; lead decision because NOTSUPP is not in the OPEN error list); needs a Linux comparison per nfs/tests/remainder.rs Evidence: n/a, pointer to the canonical row of another family. |
| DG15 | §18.16.3 unknown claim type value (>= 7) is an XDR enum error: BADXDR | u | S | A | volume.rs:727-728 `_ => NOTSUPP` | none | n | - | fixed/covered: nfs/tests/remainder.rs `open_with_an_undefined_claim_type_is_badxdr` |

### CB: callback channel (§19, §20)

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| CB01 | §19.1.3 "the server will use CB_NULL to confirm the existence of a path for RPCs from the server to client" | u | S | A | session/callback/transport.rs (`Probe`, `Link::prepare`, `Links::reply`); callback.rs:231 `check_null` | BCK (wire/backchannel.rs:20: CB_NULL with transient program number, bad program/version/flavor/payload) | y | callback path kernel (none yet; sessions SL26/SQ15 propose flags_kernel) | covered. Recorded for GlideNFS only: Linux nfsd 6.12 sends no CB_NULL on an NFSv4.1 backchannel. |
| CB02 | §19 "Both procedures, CB_NULL and CB_COMPOUND, MUST be implemented" (L28819) | MUST | C | client-only | - | - | n | - | covered (client-only) Evidence: n/a, client-only or never sent by the server. |
| CB03 | §19.2.3 "minorversion MUST be 1 for NFSv4.1" (L28963-28965) | MUST | S (sender) | A | recall.rs:259 `out.words(&[0, 1, 0, 2, 11])` (tag len 0, minor 1, ident 0, 2 ops, CB_SEQUENCE) | RCL (recall.rs:129 parses the call in the trace client); RUT | n | - | covered. Recorded on both peers: Linux sends CB_RECALL for a read delegation, GlideNFS CB_RECALL_SLOT. |
| CB04 | §19.2.3 "callback_ident is superfluous in NFSv4.1 and MUST be ignored" (§2.1, L2010) | MUST | C | client-only; server sends 0 | recall.rs:259 | - | n | - | covered (client-only) Evidence: n/a, client-only or never sent by the server. |
| CB05 | §19.2.3 CB_COMPOUND status "MUST be equal to the status of the last operation executed" | MUST | C (replier) | A: the sender verifies it | callback/recall.rs:297-330 rejects a mismatch with BAD_XDR | RUT `malformed_callback_success_does_not_consume_serial` (recall.rs:554) | n | - | covered over the wire: nfs/tests/callbacks.rs::a_cb_compound_status_that_disagrees_with_its_last_operation_is_not_an_answer (RFC 8881 §19.2.3 names no server action, so the oracle is the design rule that an invalid reply is not an answer: the slot is not advanced and the next callback repeats sequenceid 1) Evidence: n/a, the rule binds the client's reply, which the recorder writes itself, so the capture shows the recorder and not the server; the server's reaction to a disagreeing status needs a deliberately wrong reply (covered over the wire by nfs/tests/callbacks.rs). |
| CB06 | §19.2.3 tag "handled the same way as COMPOUND": the reply echoes the (empty) request tag | SHOULD | C | client-only; the server accepts and discards any reply tag up to the reply size bound | recall.rs `receive_recall` | `a_reply_tag_is_informational_and_only_malformed_xdr_refuses_it` (`nfs/tests/callbacks.rs`): non-empty tags are the slot's answer, a tag length past the reply is not; red with `x.opaque(0)` | y | - | covered (lead decision 12-20): RFC 8881 §19.2.3 "The tag field is handled the same way as that of the COMPOUND procedure" and §16.2.3 "the value of tag in the response SHOULD be the same value as provided in the request. This applies to the tag field of the CB_COMPOUND procedure as well": the server sends an empty tag, a different reply tag is a SHOULD deviation, not an XDR error; BADXDR only when the tag length runs past the reply bound Evidence: n/a, client-only or never sent by the server. |
| CB07 | §19.2.3 illegal operation codes in CB_COMPOUND are handled as in COMPOUND | u | C | client-only; the server never sends an unknown op | - | - | n | - | covered (client-only) Evidence: n/a, client-only or never sent by the server. |
| CB08 | §19.2.5 a CB_COMPOUND reply with zero results is valid: status BADXDR, BADCHAR, DELAY, INVAL, MINOR_VERS_MISMATCH, SERVERFAULT, TOO_MANY_OPS, REP_TOO_BIG, REP_TOO_BIG_TO_CACHE or REQ_TOO_BIG | u | S (sender must handle) | A | recall.rs:297-301: after status, tag and count it reads one more word for the opcode (`!= 11`); an empty results array returns BAD_XDR; transport.rs:206-209 `?` closes the transport and Link::drop may requeue the same call | none | y | callback reply kernel | fixed/covered: recall.rs `crates/glidenfs/src/nfs/tests/callbacks.rs::a_zero_result_error_reply_fails_the_call_but_keeps_the_connection` Evidence: n/a, the zero-result reply is the client's; the recorder always answers with results, so the server's handling of an empty reply is not recorded. |
| CB09 | §20.9.3 "In each CB_COMPOUND request, CB_SEQUENCE MUST appear once and MUST be the first operation" | MUST | S (sender) | A | recall.rs:259-263 (op 11 first, op 10 second) | RCL checks the order in the trace client | n | - | covered; independent (lin2c): `crates/glidenfs/src/nfs/tests/callbacks.rs::every_cb_compound_has_cb_sequence_once_and_first` |
| CB10 | §20.9.3 "NFS4ERR_SEQUENCE_POS ... if CB_SEQUENCE is in any position beyond the first; OP_NOT_IN_SESSION if another op is first" | MUST | C | client-only; the server never sends such a request | - | - | n | - | covered (client-only) Evidence: n/a, client-only or never sent by the server. |
| CB11 | §20.9.3 cachethis TRUE: "client MUST cache the reply" | MUST | C | client-only; the server sends cachethis 0 | recall.rs:263 | RCL | n | - | covered (client-only) Evidence: n/a, client-only or never sent by the server. |
| CB12 | §20.9.3 csa_sequenceid: one greater is new; equal is a retry; two or more or lower -> SEQ_MISORDERED | MUST | C | client-only for the replier; server side is the sender's serial discipline | recall.rs:263 (serial), recall.rs:332 (serial advances only on a well-formed CB_SEQUENCE success) | RUT `retry_while_the_original_is_running_is_not_a_fatal_fault` (recall.rs:387), `uncached_reply_reissues_the_idempotent_body_once` (recall.rs:404); RCL | y | callback slot kernel (none) | covered; independent (lin2c): `crates/glidenfs/src/nfs/tests/callbacks.rs::successive_callbacks_on_a_slot_count_up_by_one` Evidence: n/a, needs a second CB_COMPOUND on the same callback slot (new, retry, misordered); each peer sends one callback in the paired case, and a retry needs a lost reply the recorder does not stage. |
| CB13 | §20.9.3 "If CB_SEQUENCE returns an error, the state of the slot (sequence ID, cached reply) MUST NOT change" | MUST | C | A: the sender keeps its serial | recall.rs:304-318 | RUT `rpc_rejection_leaves_serial_intact_without_an_immediate_retry` (recall.rs:420), `malformed_callback_success_does_not_consume_serial` (recall.rs:554) | n | - | covered Evidence: n/a, needs a CB_SEQUENCE error reply and then a retry on the same slot; the recorder always replies OK. |
| CB14 | §20.9.3 "NFS4ERR_SEQ_FALSE_RETRY: client MAY detect the server's illegal reuse of a slot and sequence" | MAY | C | client-only; the sender never reuses a serial for a different body (recall.rs:332-343) | recall.rs:332 | RUT (retransmission keeps the body unchanged) | n | - | covered Evidence: n/a, client-only or never sent by the server. |
| CB15 | §20.9.3 csr_highest_slotid "SHOULD NOT be less than csa_highest_slotid" | SHOULD | C | client-only; the server ignores the two slot id fields (`x.take(8)`, recall.rs:327) | recall.rs:327 | none | n | - | covered; `crates/glidenfs/src/nfs/tests/callbacks.rs::a_reply_is_the_slots_answer_whatever_its_highest_slot_ids_say` (the SHOULD NOT binds the client; a sender must take an otherwise valid reply whatever its two slot id fields say; green on unchanged code) Evidence: n/a, client-only or never sent by the server. |
| CB16 | §20.9.3 "when the server receives the CB_SEQUENCE reply, renew the lease of state related to the client ID" | u | S | A | transport.rs:221-223 `renew_callback` on `Outcome::Renew` | RUT (race_report, small backchannel); no wire check of the renewal itself | y | - | covered: `crates/glidenfs/src/nfs/tests/callbacks.rs::only_an_executed_callback_reply_renews_the_clients_lease` (renew_callback) and `session/callback/recall.rs::only_an_executed_callback_reply_asks_for_a_lease_renewal` (Outcome::Renew only for an executed CB_SEQUENCE) Evidence: n/a, the lease renewal is server state; no frame of the capture shows it. |
| CB17 | §20.9.3 csa_referring_call_lists: "calls that created state which operations in the same CB_COMPOUND identify" | u | S | A: always empty (no delegation refers to earlier calls) | recall.rs:263 (the trailing 0 is an empty list) | RCL | n | - | covered |
| CB18 | §20.8.3 "The client MUST then progress toward reducing the session's highest slot ID to the target value" | MUST | C | client-only; server proves receipt by a solo SEQUENCE (sessions SL12) | callback/recall.rs:151-216 `advance_window` | sessions SL12 canonical | y | window_kernel (sessions SQ14) | covered (canonical) Evidence: n/a, client-only or never sent by the server. |
| CB19 | §20.8.3 "wait for outstanding requests above the target then send a single SEQUENCE with sa_highestslot = target" | u | C | client-only | - | - | n | - | covered (client-only) Evidence: n/a, client-only or never sent by the server. |
| CB20 | §20.8.4 "if the client fails to reduce, the server can assert flow control and return NFS4ERR_BADSLOT for slots above the target" | MAY | S | A | session.rs:718-720, callback/recall.rs:151-216 | sessions SL10, SL12, SQ14 (canonical); S-5 | y | window_kernel | covered (canonical) Evidence: n/a, flow control above the recall target is a MAY canonical in sessions SL10, SL12 and SQ14; the paired case records the recall but sends no request in a slot above the target. |
| CB21 | §20.8.1 `rsa_target_highest_slotid` (slotid4) is encoded with the recall target | u | S | A | recall.rs:263 `channel.window().target` | RCL (target field) | n | window_kernel | covered. Recorded for GlideNFS only: the CB_RECALL_SLOT target equals the target SEQUENCE reports next. |
| CB22 | §20.11.3 "If the server supports this callback for a given file, it MUST set OPEN4_RESULT_MAY_NOTIFY_LOCK" | MUST | S | A: flag is always set (0x20) but CB_NOTIFY_LOCK is never sent | volume.rs:864 (rflags 0x24) | pointer: locking-isolation LK-57, LK-58 (canonical), SB-A2; pynfs CALLBACK1 fails by design | y | - | covered: nfs/tests/volume/lockwire.rs::lk_open_does_not_advertise_a_callback_it_never_sends (OPEN4_RESULT_MAY_NOTIFY_LOCK clear; SB-A2 fixed; pynfs CALLBACK1 red by design); independent (lin2c): `crates/glidenfs/tests/rpc_rfc/main.rs::cb_22_open_does_not_promise_cb_notify_lock_to_a_client_without_a_callback_path` Evidence: n/a, pointer to the canonical row of another family. |
| CB23 | §20.11.4 "The server MUST NOT grant the byte-range lock until it receives a LOCK operation" | MUST | S | N: CB_NOTIFY_LOCK is never sent | - | - | n | - | covered (inapplicable) Evidence: n/a, client-only or never sent by the server. |
| CB24 | §20.11.4 "the server MUST NOT assume that the client will act based on the callback" | MUST | S | N | - | - | n | - | covered (inapplicable) Evidence: n/a, pointer to the canonical row of another family. |
| CB25 | §20.13.3 "status field of CB_ILLEGAL4res MUST be set to NFS4ERR_OP_ILLEGAL" | MUST | C | client-only | - | - | n | - | covered (client-only) Evidence: n/a, client-only or never sent by the server. |
| CB26 | §20.2.3 CB_RECALL (op 4): recall a delegation; 2 keywords on client return and server revoke | MUST/SHOULD | S/C | N: no delegation | - | - | n | - | covered (inapplicable) Evidence: n/a, client-only or never sent by the server. |
| CB27 | §2.10.6.2 callback retry, §2.10.13 path-down flags, CB_PATH_DOWN* | MUST | S | pointer: canonical sessions SL26, SL27, SQ15..SQ20, S-4, S-11 (callbacks lane deferred to this audit) | callback.rs:195-211, transport.rs | BCK; sessions rows name the missing flag kernel | y | flags_kernel | covered: SL26 and SQ16 tests (CB_PATH_DOWN_SESSION), SQ17 (BACKCHANNEL_FAULT) Evidence: n/a, pointer to the canonical row of another family. |
| CB28 | §18.34 BIND_CONN_TO_SESSION back-channel direction; BACKCHANNEL_CTL | MUST | S | pointer: canonical sessions SS*, DS* | callback.rs:124-160 | sessions rows | y | - | covered (canonical) Evidence: n/a, pointer to the canonical row of another family. |

### PN: pNFS refusal rules (§12.1, §13.1, §15.2, §18.35, §18.40-18.44)

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| PN01 | §12.1 / L15698 "a server that is not a metadata server MUST return NFS4ERR_NOTSUPP for any pNFS operation" | MUST | S | A: no pNFS role (EXCHANGE_ID returns NON_PNFS) | volume.rs:666 (ops 47-51 fall to the default arm); session.rs:42,439 | OPS (optional.rs:83, ops 47-51), LAY (layouts.rs:20, 18 uncached requests) | y | - | covered Evidence: n/a, the same observations as PN06 to PN10. |
| PN02 | §13.6 "Unless the server has a concurrent non-data-server personality ... any attempted use of operations against a data server other than those in the two subsets MUST return NFS4ERR_NOTSUPP" (binds a data server only) | MUST | S | A | volume.rs:666 | LAY | n | - | covered Evidence: re-read, recorded (remainder table, `exchange-id`: eir_flags carry no USE_PNFS_DS bit). RFC 8881 §13.6 binds a server that has the data-server role: "Unless the server has a concurrent non-data-server personality ... any attempted use of operations against a data server other than those specified in the two subsets above MUST return NFS4ERR_NOTSUPP". The old text ("a server that is not a data server MUST return NOTSUPP") misread it; there is no data-server-only operation (the two subsets are ordinary operations). GlideNFS and Linux return NON_PNFS only, so the rule imposes nothing on them. |
| PN03 | §18.35.3 Table 8: acceptable role combinations; NON_PNFS alone is acceptable | u | S | A | session.rs:42, 439-441 (CONFIRMED or not, always NON_PNFS) | `check_role` (optional.rs:9) + `reject_mixed_roles_and_inconsistent_attribute_claims` (optional.rs:190); sessions CL rows canonical for the flag mask | y | - | covered |
| PN04 | §18.35.3 client sets USE_PNFS_MDS or USE_PNFS_DS: the server may still answer NON_PNFS; flags outside (UPDATE or 0x00070103) are INVAL | u | S | A | session.rs:410-429 | DECL `mds_hint` (declines.rs:60); sessions CL canonical | y | - | covered Evidence: n/a, the same observation as PN03 and CL8 (eir_flags combinations). |
| PN05 | §5.12 pNFS attributes (fs_layout_types 62, layout_alignment 66, layout_blksize 65, layout_hint 63, layout_type 64, mdsthreshold 68) are not reported | u | S | A: no bit in the supported list | volume/attrs.rs:149-155 | `check_attributes` (optional.rs:18) compares supported_attrs with returned attributes; namespace NA rows canonical | n | - | covered. Recorded for GlideNFS only: Linux names fs_layout_type, layout_type and layout_blksize in supported_attrs, which the RFC permits. |
| PN06 | §18.40 GETDEVICEINFO -> NOTSUPP; the compound stops there (§15.2 lists NOTSUPP) | u | S | A | volume.rs:666 (op 47) | OPS, LAY (4 requests), `refusal_must_end_at_the_expected_operation` (layouts.rs:143) | y | - | covered |
| PN07 | §18.41 GETDEVICELIST -> NOTSUPP | u | S | A | volume.rs:666 (op 48) | OPS, LAY (2 requests) | y | - | covered |
| PN08 | §18.42 LAYOUTCOMMIT -> NOTSUPP | u | S | A | volume.rs:666 (op 49) | OPS, LAY | y | - | covered |
| PN09 | §18.43 LAYOUTGET -> NOTSUPP, including the OPEN-stateid case | u | S | A | volume.rs:666 (op 50) | OPS, LAY (10 requests), pynfs CSID7 (current stateid after OPEN, pNFS group) | y | - | covered |
| PN10 | §18.44 LAYOUTRETURN -> NOTSUPP (all return types) | u | S | A | volume.rs:666 (op 51) | OPS, LAY (2 requests) | y | - | covered |
| PN11 | §20.3 CB_LAYOUTRECALL and §20.12 CB_NOTIFY_DEVICEID are never sent | u | S | N | recall.rs:259-263 sends only CB_SEQUENCE and CB_RECALL_SLOT | RCL (the trace client sees only those ops) | n | - | covered Evidence: n/a, callbacks never sent; nothing to record. |
| PN12 | §16.2.3 a pNFS refusal stops processing: a following PUTROOTFH is not executed | u | S | A | nfs.rs:198-280 + reply.rs:76-106 | LAY (appends PUTROOTFH to every request and requires the reply to end at the refused op, layouts.rs:33-37) | n | reply kernel | covered Evidence: n/a, observed inside PN06 to PN10: each expect list ends at the refused operation. |

### MS: multi-server namespace (§11) -- refusal side

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| MS01 | §11.2, §11.16-11.18 fs_locations (24), fs_locations_info, fs_status (61) and change_policy (60) are not advertised, and NFS4ERR_MOVED is never returned | u | S | A: single server, one namespace; no MOVED in crates/glidenfs/src | volume/attrs.rs:149-155 | `check_attributes` (optional.rs:18) only checks consistency; nothing asserts that the attributes are absent or that MOVED never appears | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/rows.rs::rows_migration_attributes_are_absent_and_moved_is_never_returned`; independent (lin2c): `crates/glidenfs/src/nfs/tests/independent_c.rs::na_27_ms01_every_attribute_returned_is_one_supported_attrs_names`. Recorded for GlideNFS only (supported_attrs lacks 24, 60, 61, 67); that MOVED is never returned is an absence no capture proves. |
| MS02 | §11.4 and §2.10.13 SEQ4_STATUS_LEASE_MOVED and RESTART_RECLAIM_NEEDED flags are never set | u | S | A | session.rs:746-757 (flag word carries callback health only) | pointer: canonical sessions SQ19, CL6; io-recovery SS-* | n | flags_kernel | covered (canonical) Evidence: n/a, pointer to the canonical row of another family. |
| MS03 | §18.35.3 EXCHGID4_FLAG_SUPP_MOVED_REFER (0x1) and SUPP_MOVED_MIGR (0x2) are not set by the server | u | S | A | session.rs:439-441 | pointer: canonical sessions CL6 | n | - | covered (canonical) Evidence: n/a, pointer to the canonical row of another family. |
| MS04 | §18.51 RECLAIM_COMPLETE with one_fs TRUE on a migrating filesystem | u | S | pointer: canonical state ST-K03, ST-K09 | nfs.rs:222-232 | see ST-K03 | n | - | covered (canonical) Evidence: n/a, pointer to the canonical row of another family. |

### KW: keyword occurrences outside requirement spans (README.md:380-410, 57 occurrences)

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| KW01 | RFC 2119 keyword definitions: 5662 L83-84, 8434 L305-307, 8881 L443-444 (31 occurrences) | MUST/SHOULD/MAY (definitions) | - | not an obligation | - | - | n | - | covered (non-normative) Evidence: n/a, non-normative or inventory row. |
| KW02 | Headings containing keywords: 8178 L1165 and L1224; 8881 L1781 (§2.9.1), L4996 (§5.1), L5007 (§5.2), L5153 (§5.6), L5209 (§5.7), L5412 (§5.8.1), L5516 (§5.8.2), L20961 (§17) (13 occurrences) | REQUIRED/OPTIONAL (titles) | - | not an obligation; the rules sit in the sections beneath, audited by the owning lanes | - | - | n | - | covered (non-normative) Evidence: n/a, non-normative or inventory row. |
| KW03 | RFC 8178 L199, L220, L231, L236, L1152: terminology on "REQUIRED"/"OPTIONAL" feature status in the version-management discussion (7 occurrences) | MUST/SHOULD (descriptive) | S | A: minor version 1 only; XDR of existing operations unchanged | nfs.rs:54 | none | n | - | closed (decision): informational, RFC 8178 terminology only Evidence: n/a, non-normative or inventory row. |
| KW04 | RFC 8434 L605-606, L625, L631: layout validation discussion (4 occurrences) | MAY/SHOULD (descriptive) | C/S | N: no layouts | - | - | n | - | covered (inapplicable) Evidence: n/a, non-normative or inventory row. |
| KW05 | RFC 8881 L7110 (§6.3.2 commentary): "the methods have behaviors specified with SHOULD ... intentional" (1 occurrence) | SHOULD (commentary) | - | not an obligation; ACL attributes are unsupported (attrs.rs:149-155) | - | - | n | - | covered (non-normative) Evidence: n/a, non-normative or inventory row. |
| KW06 | RFC 8881 L31482 (appendix on EXCHANGE_ID slot sequence): historical quotation of "MUST NOT" (1 occurrence) | MUST NOT (quoted) | - | not an obligation; the current rule is §18.35.3, sessions canonical | - | - | n | - | covered (non-normative) Evidence: n/a, non-normative or inventory row. |

### RS: five repeated spans (REPEATED_FIELDS, audit.py:251-263; supplements.txt)

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| RS01 | §18.18.3 L23647-23650 "share_access and share_deny ... MUST reply with NFS4ERR_INVAL" (two field extractions of one span) | MUST | S | A | canonical: state ST-D02, ST-D03, ST-D04 | state.rs:112-116; SHARE oracle (shares.rs) | y | share kernel (exists) | covered (canonical) Evidence: n/a, pointer to the canonical row of another family. |
| RS02 | §18.35.3 L25735-25738 "spo_must_enforce and spo_must_allow" | MUST | S | A | canonical: sessions CL10 and locking-isolation TI-32 | session.rs:348 | y | - | covered (canonical) Evidence: n/a, pointer to the canonical row of another family. |
| RS03 | §18.36.3 L26321-26325 "ca_maxresponsesize and ca_maxresponsesize_cached" | MUST | S | A | remainder row `create-session` (sessions CS9) | session.rs CREATE_SESSION | y | - | covered (canonical) Evidence: recorded (remainder table, `create-session`: the granted fore and back ca_maxresponsesize and ca_maxresponsesize_cached are no larger than the offer). |
| RS04 | §18.36.3 L26350-26357 "ca_maxoperations" (two extractions) | MUST | S | A | remainder row `create-session` (sessions CS10) | session.rs CREATE_SESSION | y | - | covered (canonical) Evidence: recorded (remainder table, `create-session`: the granted back-channel ca_maxoperations equals the offer). |
| RS05 | §18.36.3 L26359-26363 "ca_maxrequests" (two extractions) and "ca_rdma_ird" | MUST | S | A | remainder row `create-session` (sessions CS10 and CS26) | session.rs CREATE_SESSION | y | - | covered (canonical) Evidence: recorded (remainder table, `create-session`: the granted back-channel ca_maxrequests equals the offer and the fore ca_rdma_ird has no more elements than offered). |

### INV: operations and procedures missing from verify/operations.tsv

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| INV01 | §18.52 ILLEGAL (op 10044) has no row in operations.tsv | u | S | A | nfs.rs:34 | IL rows | n | - | closed (decision): `operations.tsv` mirrors RFC 8881 tables 16 and 17 and `duvet/audit.py` pins it equal to them, so procedures are not added; ILLEGAL is covered by IL03 (`nfs/tests/remainder.rs::undefined_and_illegal_opcodes_answer_op_illegal`) Evidence: n/a, non-normative or inventory row. |
| INV02 | §20.13 CB_ILLEGAL (op 10044 on the callback side) has no row | u | S | N: never sent | - | - | n | - | closed (decision): the server never sends CB_ILLEGAL; the only callback operations it sends are CB_SEQUENCE and CB_RECALL_SLOT (`nfs/tests/callbacks.rs::every_cb_compound_has_cb_sequence_once_and_first`), and a client reply that carries any other first result is refused as BAD_XDR (`a_zero_result_error_reply_fails_the_call_but_keeps_the_connection`); `operations.tsv` mirrors RFC 8881 tables 16 and 17 and does not list callback-side illegal operations (see INV01) Evidence: n/a, non-normative or inventory row. |
| INV03 | §16.1 NULL (procedure 0) has no row | u | S | A | rpc.rs:193-196 | RC01, RC02 | n | - | closed (decision): `operations.tsv` mirrors RFC 8881 tables 16 and 17 and `duvet/audit.py` pins it equal to them, so procedures are not added; NULL is covered by RC01, RC02 Evidence: n/a, non-normative or inventory row. |
| INV04 | §16.2 COMPOUND (procedure 1) has no row | u | S | A | rpc.rs:197-200 | RC rows | n | - | closed (decision): `operations.tsv` mirrors RFC 8881 tables 16 and 17 and `duvet/audit.py` pins it equal to them, so procedures are not added; COMPOUND is covered by the RC rows Evidence: n/a, non-normative or inventory row. |
| INV05 | §19.1 CB_NULL (callback procedure 0) has no row | u | S | A | callback.rs:231 | CB01 | n | - | closed (decision): `operations.tsv` mirrors RFC 8881 tables 16 and 17 and `duvet/audit.py` pins it equal to them, so procedures are not added; CB_NULL is covered by CB01 Evidence: n/a, non-normative or inventory row. |
| INV06 | §19.2 CB_COMPOUND (callback procedure 1) has no row | u | S | A | recall.rs:259 | CB03..CB17 | n | - | closed (decision): `operations.tsv` mirrors RFC 8881 tables 16 and 17 and `duvet/audit.py` pins it equal to them, so procedures are not added; CB_COMPOUND is covered by CB03 to CB17 Evidence: n/a, non-normative or inventory row. |

### DA: delegation, client-side caching (§10) -- one row per keyworded subsection

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| DA01 | §10.2 Delegation and Callbacks: "access, clients MUST NOT assume that a delegation will be granted and" [3 keyword lines: L9445, L9446, L9465] | MUST (MUST NOT 1, MUST 2) | S/C | N (1 server-side line(s)): no delegation is ever granted (volume.rs:866-870), so the server-side rule has no trigger; client-only (2 line(s)) | - | gate: DECL/DLG/OPS check the refusals (DG02, DG04, DG06, DG08, DG10) | n | - | covered (inapplicable; gate rows DG02, DG08, DG10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| DA02 | §10.2.1 Delegation Recovery: "To allow for this type of client recovery, the server MAY extend the" [6 keyword lines: L9547, L9561, L9562, L9564, L9568, L9607] | MUST (MAY 2, MUST NOT 1, MUST 3) | S/C | N (4 server-side line(s)): no delegation is ever granted (volume.rs:866-870), so the server-side rule has no trigger; client-only (2 line(s)) | - | gate: DECL/DLG/OPS check the refusals (DG02, DG04, DG06, DG08, DG10) | n | - | covered (inapplicable; gate rows DG02, DG08, DG10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| DA03 | §10.3.1 Data Caching and OPENs: "cache validation approach by the client MUST include the use of" [1 keyword lines: L9687] | MUST (MUST 1) | C | client-only (all 1 keyword line(s) bind the client) | - | gate: DECL/DLG/OPS check the refusals (DG02, DG04, DG06, DG08, DG10) | n | - | covered (inapplicable; gate rows DG02, DG08, DG10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| DA04 | §10.4.1 Open Delegation and Data Caching: "type of OPEN. Although a client SHOULD NOT use special stateids when" [1 keyword lines: L9990] | SHOULD (SHOULD NOT 1) | C | client-only (all 1 keyword line(s) bind the client) | - | gate: DECL/DLG/OPS check the refusals (DG02, DG04, DG06, DG08, DG10) | n | - | covered (inapplicable; gate rows DG02, DG08, DG10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| DA05 | §10.4.3 Handling of CB_GETATTR: "For simplicity of implementation, the client MAY for each CB_GETATTR" [9 keyword lines: L10099, L10111, L10113, L10114, L10145, L10148, L10150, L10154, L10195] | MUST (MAY 3, MUST 4, SHOULD 1, OPTIONAL 1) | S/C | N (4 server-side line(s)): no delegation is ever granted (volume.rs:866-870), so the server-side rule has no trigger; client-only (5 line(s)) | - | gate: DECL/DLG/OPS check the refusals (DG02, DG04, DG06, DG08, DG10) | n | - | covered (inapplicable; gate rows DG02, DG08, DG10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| DA06 | §10.4.5 Clients That Fail to Honor Delegation Recalls: "returned. In this situation, servers SHOULD revoke delegations that" [1 keyword lines: L10314] | SHOULD (SHOULD 1) | S | N: no delegation is ever granted (volume.rs:866-870), so the server-side rule has no trigger | - | gate: DECL/DLG/OPS check the refusals (DG02, DG04, DG06, DG08, DG10) | n | - | covered (inapplicable; gate rows DG02, DG08, DG10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| DA07 | §10.4.7 Delegations via WANT_DELEGATION: "operations, servers MAY provide delegations separate from open, via" [2 keyword lines: L10356, L10357] | MAY (MAY 1, OPTIONAL 1) | S | N: no delegation is ever granted (volume.rs:866-870), so the server-side rule has no trigger | - | gate: DECL/DLG/OPS check the refusals (DG02, DG04, DG06, DG08, DG10) | n | - | covered (inapplicable; gate rows DG02, DG08, DG10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| DA08 | §10.6 Attribute Caching: "the client MUST NOT maintain a cache of modified attributes." [2 keyword lines: L10520, L10527] | MUST (MUST NOT 1, SHOULD NOT 1) | C | client-only (all 2 keyword line(s) bind the client) | - | gate: DECL/DLG/OPS check the refusals (DG02, DG04, DG06, DG08, DG10) | n | - | covered (inapplicable; gate rows DG02, DG08, DG10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| DA09 | §10.7 Data and Metadata Caching and Memory Mapped Files: "server MAY fail to update attributes of a file that is being accessed" [8 keyword lines: L10562, L10573, L10590, L10594, L10638, L10641, L10644, L10646] | MUST (MAY 6, OPTIONAL 1, MUST 1) | S/C | N (2 server-side line(s)): no delegation is ever granted (volume.rs:866-870), so the server-side rule has no trigger; client-only (6 line(s)) | - | gate: DECL/DLG/OPS check the refusals (DG02, DG04, DG06, DG08, DG10) | n | - | covered (inapplicable; gate rows DG02, DG08, DG10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| DA10 | §10.8 Name and Directory Caching without Directory Delegations: "below) is OPTIONAL for servers to implement. Even where it is" [1 keyword lines: L10652] | MAY (OPTIONAL 1) | S | N: no delegation is ever granted (volume.rs:866-870), so the server-side rule has no trigger | - | gate: DECL/DLG/OPS check the refusals (DG02, DG04, DG06, DG08, DG10) | n | - | covered (inapplicable; gate rows DG02, DG08, DG10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| DA11 | §10.9.1 Introduction to Directory Delegations: "Delegation of directory contents is an OPTIONAL feature of NFSv4.1." [1 keyword lines: L10809] | MAY (OPTIONAL 1) | S | N: no delegation is ever granted (volume.rs:866-870), so the server-side rule has no trigger | - | gate: DECL/DLG/OPS check the refusals (DG02, DG04, DG06, DG08, DG10) | n | - | covered (inapplicable; gate rows DG02, DG08, DG10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| DA12 | §10.9.2 Directory Delegation Design: "client modifies the directory, the server MUST recall the delegation" [1 keyword lines: L10865] | MUST (MUST 1) | C | client-only (all 1 keyword line(s) bind the client) | - | gate: DECL/DLG/OPS check the refusals (DG02, DG04, DG06, DG08, DG10) | n | - | covered (inapplicable; gate rows DG02, DG08, DG10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |

### MA: multi-server namespace (§11) -- one row per keyworded subsection

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| MA01 | §11 Multi-Server Namespace: "such multi-server namespaces is OPTIONAL; however, and for many" [1 keyword lines: L10930] | MAY (OPTIONAL 1) | S | N: single server and one namespace: no fs_locations, no MOVED, no migration or referral (volume/attrs.rs:149-155) | - | none (absence is unchecked; see MS01) | n | - | covered (inapplicable; gate row MS01 is a gap) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| MA02 | §11.1.2 Terminology Related to File System Location: "all such endpoints MUST designate a way of connecting to a single" [1 keyword lines: L11061] | MUST (MUST 1) | S | N: single server and one namespace: no fs_locations, no MOVED, no migration or referral (volume/attrs.rs:149-155) | - | none (absence is unchecked; see MS01) | n | - | covered (inapplicable; gate row MS01 is a gap) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| MA03 | §11.2 File System Location Attributes: "The fs_locations_info RECOMMENDED attribute allows specification of" [2 keyword lines: L11136, L11161] | SHOULD (RECOMMENDED 1, SHOULD 1) | S | N: single server and one namespace: no fs_locations, no MOVED, no migration or referral (volume/attrs.rs:149-155) | - | none (absence is unchecked; see MS01) | n | - | covered (inapplicable; gate row MS01 is a gap) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| MA04 | §11.3 File System Presence or Absence: "NFS4ERR_MOVED, it MUST support the fs_locations attribute and SHOULD" [2 keyword lines: L11189, L11222] | MUST (MUST 1, RECOMMENDED 1) | S | N: single server and one namespace: no fs_locations, no MOVED, no migration or referral (volume/attrs.rs:149-155) | - | none (absence is unchecked; see MS01) | n | - | covered (inapplicable; gate row MS01 is a gap) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| MA05 | §11.4.1 GETATTR within an Absent File System: "are normally REQUIRED, will not be available on an absent file" [5 keyword lines: L11245, L11247, L11248, L11268, L11284] | MUST (REQUIRED 2, SHOULD 1, RECOMMENDED 1, SHOULD NOT 1) | S | N: single server and one namespace: no fs_locations, no MOVED, no migration or referral (volume/attrs.rs:149-155) | - | none (absence is unchecked; see MS01) | n | - | covered (inapplicable; gate row MS01 is a gap) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| MA06 | §11.4.2 READDIR and Absent File Systems: "absence, even one that is ordinarily REQUIRED, does not result in" [1 keyword lines: L11316] | MUST (REQUIRED 1) | S | N: single server and one namespace: no fs_locations, no MOVED, no migration or referral (volume/attrs.rs:149-155) | - | none (absence is unchecked; see MS01) | n | - | covered (inapplicable; gate row MS01 is a gap) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| MA07 | §11.5 Uses of File System Location Information: "is OPTIONAL, a server may choose to take action to hide migration and" [1 keyword lines: L11365] | MAY (OPTIONAL 1) | C | client-only (all 1 keyword line(s) bind the client) | - | none (absence is unchecked; see MS01) | n | - | covered (inapplicable; gate row MS01 is a gap) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| MA08 | §11.5.4 File System Replication: "one. The server SHOULD NOT indicate that these two entries (for" [1 keyword lines: L11554] | SHOULD (SHOULD NOT 1) | S | N: single server and one namespace: no fs_locations, no MOVED, no migration or referral (volume/attrs.rs:149-155) | - | none (absence is unchecked; see MS01) | n | - | covered (inapplicable; gate row MS01 is a gap) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| MA09 | §11.11.3 Fileids and File System Transitions: "fileid is not a REQUIRED attribute, many servers support fileids and" [1 keyword lines: L12080] | MUST (REQUIRED 1) | S | N: single server and one namespace: no fs_locations, no MOVED, no migration or referral (volume/attrs.rs:149-155) | - | none (absence is unchecked; see MS01) | n | - | covered (inapplicable; gate row MS01 is a gap) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| MA10 | §11.11.4 Fsids and File System Transitions: "SHOULD do GETATTRs to determine the fsid attribute on all known" [1 keyword lines: L12147] | SHOULD (SHOULD 1) | C | client-only (all 1 keyword line(s) bind the client) | - | none (absence is unchecked; see MS01) | n | - | covered (inapplicable; gate row MS01 is a gap) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| MA11 | §11.14.3 Server Responsibilities in Effecting Session Transfer: "To address these issues, a destination server MAY do any of the" [1 keyword lines: L13253] | MAY (MAY 1) | S | N: single server and one namespace: no fs_locations, no MOVED, no migration or referral (volume/attrs.rs:149-155) | - | none (absence is unchecked; see MS01) | n | - | covered (inapplicable; gate row MS01 is a gap) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| MA12 | §11.16 The Attribute fs_locations: "SHOULD be assumed. A zero-length string SHOULD be used to indicate" [5 keyword lines: L13640, L13662, L13705, L13711, L13755] | MUST (SHOULD 3, MUST 2) | S | N: single server and one namespace: no fs_locations, no MOVED, no migration or referral (volume/attrs.rs:149-155) | - | none (absence is unchecked; see MS01) | n | - | covered (inapplicable; gate row MS01 is a gap) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| MA13 | §11.17 The Attribute fs_locations_info: "supports fs_locations_info MUST support fs_locations as well." [1 keyword lines: L13770] | MUST (MUST 1) | S | N: single server and one namespace: no fs_locations, no MOVED, no migration or referral (volume/attrs.rs:149-155) | - | none (absence is unchecked; see MS01) | n | - | covered (inapplicable; gate row MS01 is a gap) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| MA14 | §11.17.1 The fs_locations_server4 Structure: "currently being accessed (via GETATTR), a zero-length string MAY" [2 keyword lines: L13975, L14011] | SHOULD (MAY 1, SHOULD NOT 1) | S | N: single server and one namespace: no fs_locations, no MOVED, no migration or referral (volume/attrs.rs:149-155) | - | none (absence is unchecked; see MS01) | n | - | covered (inapplicable; gate row MS01 is a gap) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| MA15 | §11.17.3 The fs_locations_item4 Structure: "Informational RFC defining such variables is RECOMMENDED." [1 keyword lines: L14353] | SHOULD (RECOMMENDED 1) | S | N: single server and one namespace: no fs_locations, no MOVED, no migration or referral (volume/attrs.rs:149-155) | - | none (absence is unchecked; see MS01) | n | - | covered (inapplicable; gate row MS01 is a gap) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| MA16 | §11.18 The Attribute fs_status: "out delegations, they SHOULD be recalled before an inconsistent" [4 keyword lines: L14486, L14487, L14490, L14549] | MUST (SHOULD 3, MUST 1) | S | N: single server and one namespace: no fs_locations, no MOVED, no migration or referral (volume/attrs.rs:149-155) | - | none (absence is unchecked; see MS01) | n | - | covered (inapplicable; gate row MS01 is a gap) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |

### PA: parallel NFS (§12) and the file layout type (§13) -- one row per keyworded subsection

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| PA01 | §12.1 Introduction: "pNFS is an OPTIONAL feature within NFSv4.1; the pNFS feature set" [2 keyword lines: L14592, L14630] | MAY (OPTIONAL 2) | S | N: EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA02 | §12.2.5 Storage Protocol: "this, the pNFS server MUST support normal NFSv4.1 access to any file" [1 keyword lines: L14723] | MUST (MUST 1) | S | N: EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA03 | §12.2.6 Control Protocol: "A particular control protocol is not REQUIRED by NFSv4.1 but" [1 keyword lines: L14740] | MUST (REQUIRED 1) | S | N: EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA04 | §12.2.7 Layout Types: "protocol, MUST support at least one layout type. A private sub-range" [4 keyword lines: L14756, L14758, L14777, L14779] | MUST (MUST 2, MAY 1, SHOULD 1) | S/C | N (3 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (1 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA05 | §12.2.10 Device IDs: "deleted by the server, the server MUST NOT reuse the device ID for" [2 keyword lines: L14862, L14891] | MUST (MUST NOT 1, MUST 1) | S | N: EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA06 | §12.3 pNFS Operations: "OPTIONAL feature, if pNFS is implemented, some operations are" [2 keyword lines: L14900, L14901] | MUST (OPTIONAL 1, REQUIRED 1) | S | N: EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA07 | §12.5.1 Guarantees Provided by Layouts: "The requirement of NFSv4.1 that all user access rights MUST be" [7 keyword lines: L14959, L14967, L14980, L14992, L14994, L14996, L14999] | MUST (MUST 4, SHOULD 2, MUST NOT 1) | S/C | N (5 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (2 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA08 | §12.5.2 Getting a Layout: "MUST present an open stateid, a delegation stateid, or a byte-range" [4 keyword lines: L15015, L15019, L15020, L15022] | MUST (MUST 3, MUST NOT 1) | S/C | N (2 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (2 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA09 | §12.5.3 Layout Stateid: "Once the client receives a layout stateid, it MUST use the correct" [6 keyword lines: L15075, L15094, L15096, L15098, L15105, L15108] | MUST (MUST 5, MUST NOT 1) | S/C | N (1 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (5 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA10 | §12.5.4 Committing a Layout: "LAYOUTCOMMIT. The metadata server is not REQUIRED to maintain a" [6 keyword lines: L15134, L15147, L15153, L15162, L15200, L15231] | MUST (REQUIRED 1, MUST 2, MAY 2, SHOULD 1) | S/C | N (2 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (4 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA11 | §12.5.5 Recalling a Layout: "A REMOVE operation SHOULD cause the metadata server to recall the" [12 keyword lines: L15285, L15292, L15295, L15298, L15308, L15310, L15352, L15369, L15377, L15379, L15390, L15399] | MUST (SHOULD 4, MUST NOT 3, MUST 5) | S/C | N (5 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (7 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA12 | §12.5.5.2.1 Layout Recall and Return Sequencing: "CB_LAYOUTRECALL. A client MUST NOT process a CB_LAYOUTRECALL that" [4 keyword lines: L15423, L15431, L15440, L15443] | MUST (MUST NOT 1, MUST 2, MAY 1) | S/C | N (1 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (3 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA13 | §12.5.5.2.1.1 Get/Return Sequencing: "the same COMPOUND request since the server MUST process these in" [3 keyword lines: L15474, L15476, L15477] | MUST (MUST 1, MUST NOT 2) | S/C | N (2 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (1 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA14 | §12.5.5.2.1.4 Wraparound and Validation of Seqid: "The server MUST support a minimum VALID_SEQID_RANGE. The minimum is" [2 keyword lines: L15589, L15594] | MUST (MUST 1, MAY 1) | S | N: EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA15 | §12.5.5.2.1.5 Bulk Recall and Return: "races via the seqid is not possible. The server MUST NOT initiate" [11 keyword lines: L15614, L15623, L15626, L15629, L15632, L15635, L15638, L15642, L15645, L15649, L15653] | MUST (MUST NOT 5, MAY 1, MUST 5) | S/C | N (6 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (5 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA16 | §12.5.7 Metadata Server Write Propagation: "written data), the metadata server MUST ensure that storage devices" [3 keyword lines: L15673, L15676, L15678] | MUST (MUST 3) | S | N: EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA17 | §12.6 pNFS Mechanics: "EXCHGID4_FLAG_USE_PNFS_MDS, it MUST send an EXCHANGE_ID to the server" [5 keyword lines: L15693, L15698, L15708, L15713, L15714] | MUST (MUST 2, OPTIONAL 1, MUST NOT 1, RECOMMENDED 1) | S/C | N (2 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (3 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA18 | §12.7.2 Dealing with Lease Expiration on the Client: "If a client believes its lease has expired, it MUST NOT send I/O to" [4 keyword lines: L15790, L15796, L15810, L15824] | MUST (MUST NOT 2, SHOULD 1, SHOULD NOT 1) | C | client-only (all 4 keyword line(s) bind the client) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA19 | §12.7.3 Dealing with Loss of Layout State on the Metadata Server: "The metadata server and its storage devices MUST solve this by" [2 keyword lines: L15845, L15846] | MUST (MUST 2) | S/C | N (1 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (1 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA20 | §12.7.4 Recovery from Metadata Server Restart: "specific context in Section 12.7.2, Paragraph 2. The client MUST" [2 keyword lines: L15858, L15927] | MUST (MUST 2) | S/C | N (1 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (1 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA21 | §12.7.6 Storage Device Recovery: "The client SHOULD immediately WRITE the data to the metadata server," [1 keyword lines: L15989] | SHOULD (SHOULD 1) | C | client-only (all 1 keyword line(s) bind the client) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA22 | §12.9 Security Considerations for pNFS: "pNFS implementations MUST NOT remove NFSv4.1's access controls. The" [2 keyword lines: L16051, L16062] | MUST (MUST NOT 1, SHOULD NOT 1) | S | N: EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA23 | §13.1 Client ID and Session Considerations: "Sessions are a REQUIRED feature of NFSv4.1, and this extends to both" [8 keyword lines: L16083, L16098, L16102, L16137, L16142, L16170, L16177, L16186] | MUST (REQUIRED 1, MAY 1, MUST 2, SHOULD 2, RECOMMENDED 2) | S/C | N (5 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (3 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA24 | §13.1.1 Sessions Considerations for Data Servers: "EXCHGID4_FLAG_USE_PNFS_DS role, the client MAY assume that the" [4 keyword lines: L16207, L16209, L16211, L16218] | MUST (MAY 1, MUST 3) | S/C | N (3 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (1 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA25 | §13.2 File Layout Definitions: "server that has multiple stripe units per stripe MAY store each unit" [1 keyword lines: L16247] | MAY (MAY 1) | S | N: EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA26 | §13.3 File Layout Data Types: "NFL4_UFLG_STRIPE_UNIT_SIZE_MASK (thus, the stripe unit size MUST be a" [11 keyword lines: L16307, L16346, L16348, L16376, L16404, L16416, L16421, L16425, L16430, L16433, L16440] | MUST (MUST 9, SHOULD 1, MUST NOT 1) | S | N: EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA27 | §13.4.3 Interpreting the File Layout Using Dense Packing: "unit MUST use a different filehandle. If the client wants to write" [1 keyword lines: L16656] | MUST (MUST 1) | S | N: EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA28 | §13.4.4 Sparse and Dense Stripe Unit Packing: "the holes, then an error MUST be returned by the data server. Using" [2 keyword lines: L16749, L16793] | MUST (MUST 2) | S/C | N (1 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (1 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA29 | §13.5 Data Server Multipathing: "are less optimal paths to the data than others, then the MDS SHOULD" [6 keyword lines: L16822, L16825, L16828, L16832, L16835, L16843] | SHOULD (SHOULD 4, RECOMMENDED 2) | S/C | N (4 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (2 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA30 | §13.6 Operations Sent to NFSv4.1 Data Servers: "Clients accessing data on an NFSv4.1 data server MUST send only the" [17 keyword lines: L16852, L16855, L16868, L16869, L16872, L16873, L16880, L16883, L16885, L16886, L16901, L16924, L16932, L16941 ... (+3)] | MUST (MUST 12, MUST NOT 3, MAY 1, RECOMMENDED 1) | S/C | N (12 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (5 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA31 | §13.7 COMMIT through Metadata Server: "server to the client of the REQUIRED way of performing COMMIT, either" [5 keyword lines: L16969, L16975, L16982, L16995, L16998] | MUST (REQUIRED 1, MUST 4) | S/C | N (4 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (1 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA32 | §13.8 The Layout Iomode: "the client SHOULD set the iomode based on its intent to read or write" [2 keyword lines: L17034, L17037] | SHOULD (SHOULD 2) | C | client-only (all 2 keyword line(s) bind the client) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA33 | §13.9.1 Global Stateid Requirements: "When the client sends I/O to a data server, the stateid used MUST NOT" [4 keyword lines: L17045, L17053, L17058, L17092] | MUST (MUST NOT 1, MUST 3) | S/C | N (3 server-side line(s)): EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666); client-only (1 line(s)) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA34 | §13.9.2 Data Server State Propagation: "implementation MUST take care of propagating changes of this state to" [10 keyword lines: L17099, L17101, L17103, L17113, L17115, L17141, L17144, L17146, L17171, L17174] | MUST (MUST 9, SHOULD 1) | S | N: EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA35 | §13.10 Data Server Component File Size: "size MUST be prepared to deal with these EOF conditions. When the" [1 keyword lines: L17206] | MUST (MUST 1) | C | client-only (all 1 keyword line(s) bind the client) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA36 | §13.11 Layout Revocation and Fencing: "reason, once a client's layout has been revoked, the pNFS server MUST" [2 keyword lines: L17238, L17240] | MUST (MUST 2) | C | client-only (all 2 keyword line(s) bind the client) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| PA37 | §13.12 Security Considerations for the File Layout Type: "The NFSv4.1 file layout type MUST adhere to the security" [7 keyword lines: L17270, L17271, L17276, L17290, L17293, L17296, L17301] | MUST (MUST 5, MAY 1, SHOULD 1) | S | N: EXCHANGE_ID answers NON_PNFS and ops 47-51 are NOTSUPP (session.rs:42,439; volume.rs:666) | - | gate: OPS/LAY check the refusals (PN01-PN12) | n | - | covered (inapplicable; gate rows PN01-PN12) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |

### LA: layout and device operations (§18.40-§18.44) -- one row per keyworded subsection

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| LA01 | §18.40.3 DESCRIPTION: "zero, NFS4ERR_TOOSMALL MUST NOT be returned." [4 keyword lines: L26937, L26940, L26941, L26962] | MUST (MUST NOT 1, MUST 1, SHOULD 1, MAY 1) | S/C | N (2 server-side line(s)): op is NOTSUPP (volume.rs:666), so none of the layout or device rules is reachable; client-only (2 line(s)) | - | gate: OPS/LAY (PN06-PN10) | n | - | covered (inapplicable; gate rows PN06-PN10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| LA02 | §18.40.4 IMPLEMENTATION: "The client SHOULD request a notification for changes or deletion of a" [2 keyword lines: L26983, L26993] | MUST (SHOULD 1, MUST NOT 1) | S/C | N (1 server-side line(s)): op is NOTSUPP (volume.rs:666), so none of the layout or device rules is reachable; client-only (1 line(s)) | - | gate: OPS/LAY (PN06-PN10) | n | - | covered (inapplicable; gate rows PN06-PN10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| LA03 | §18.41.3 DESCRIPTION: "gdla_cookieverf MUST be ignored by the server when gdla_cookie is" [2 keyword lines: L27073, L27076] | MUST (MUST 2) | S | N: op is NOTSUPP (volume.rs:666), so none of the layout or device rules is reachable | - | gate: OPS/LAY (PN06-PN10) | n | - | covered (inapplicable; gate rows PN06-PN10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| LA04 | §18.42.3 DESCRIPTION: "byte-range MUST overlap with one or more existing layouts previously" [8 keyword lines: L27148, L27172, L27174, L27178, L27187, L27193, L27202, L27203] | MUST (MUST 8) | S/C | N (4 server-side line(s)): op is NOTSUPP (volume.rs:666), so none of the layout or device rules is reachable; client-only (4 line(s)) | - | gate: OPS/LAY (PN06-PN10) | n | - | covered (inapplicable; gate rows PN06-PN10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| LA05 | §18.42.4 IMPLEMENTATION: "The client MAY also use LAYOUTCOMMIT with the loca_reclaim field set" [1 keyword lines: L27247] | MAY (MAY 1) | C | client-only (all 1 keyword line(s) bind the client) | - | gate: OPS/LAY (PN06-PN10) | n | - | covered (inapplicable; gate rows PN06-PN10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| LA06 | §18.43.3 DESCRIPTION: "layouts and device ID to device address mappings, then it MUST return" [54 keyword lines: L27311, L27322, L27333, L27349, L27353, L27357, L27361, L27371, L27375, L27378, L27383, L27387, L27390, L27393 ... (+40)] | MUST (MUST 32, MAY 13, SHOULD 6, MUST NOT 3) | S/C | N (50 server-side line(s)): op is NOTSUPP (volume.rs:666), so none of the layout or device rules is reachable; client-only (4 line(s)) | - | gate: OPS/LAY (PN06-PN10) | n | - | covered (inapplicable; gate rows PN06-PN10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| LA07 | §18.43.4 IMPLEMENTATION: "device ID, the metadata server MUST NOT delete the device ID until" [1 keyword lines: L27709] | MUST (MUST NOT 1) | C | client-only (all 1 keyword line(s) bind the client) | - | gate: OPS/LAY (PN06-PN10) | n | - | covered (inapplicable; gate rows PN06-PN10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| LA08 | §18.44.3 DESCRIPTION: "the client MUST NOT use the returned layout(s) and the associated" [9 keyword lines: L27796, L27828, L27844, L27845, L27863, L27864, L27872, L27890, L27892] | MUST (MUST NOT 2, MUST 6, SHOULD 1) | S/C | N (3 server-side line(s)): op is NOTSUPP (volume.rs:666), so none of the layout or device rules is reachable; client-only (6 line(s)) | - | gate: OPS/LAY (PN06-PN10) | n | - | covered (inapplicable; gate rows PN06-PN10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| LA09 | §18.44.4 IMPLEMENTATION: "callback MUST be serialized with any outstanding, intersecting" [2 keyword lines: L27912, L27929] | MUST (MUST 1, MAY 1) | S/C | N (1 server-side line(s)): op is NOTSUPP (volume.rs:666), so none of the layout or device rules is reachable; client-only (1 line(s)) | - | gate: OPS/LAY (PN06-PN10) | n | - | covered (inapplicable; gate rows PN06-PN10) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |

### CA: callback operations never sent (§20.1-§20.7, §20.10, §20.12) -- one row per keyworded subsection

| id | RFC § and quote | keyword | party | disposition | production path | existing independent check | cmp | proof | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| CA01 | §20.3.3 DESCRIPTION: "matching layout is found, it MUST be returned using the" [5 keyword lines: L29176, L29189, L29190, L29216, L29222] | MUST (MUST 3, SHOULD NOT 1, MUST NOT 1) | S/C | N (4 server-side line(s)): the server sends only CB_NULL, CB_SEQUENCE and CB_RECALL_SLOT (recall.rs:259-263); this callback is never sent; client-only (1 line(s)) | - | gate: RCL sees only the three ops | n | - | covered (inapplicable; gate rows CB26, PN11) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| CA02 | §20.3.4 IMPLEMENTATION: "returns MUST specify the full range being recalled (see" [3 keyword lines: L29260, L29264, L29267] | MUST (MUST 2, MAY 1) | S/C | N (2 server-side line(s)): the server sends only CB_NULL, CB_SEQUENCE and CB_RECALL_SLOT (recall.rs:259-263); this callback is never sent; client-only (1 line(s)) | - | gate: RCL sees only the three ops | n | - | covered (inapplicable; gate rows CB26, PN11) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| CA03 | §20.4.3 DESCRIPTION: "request, it SHOULD send a sequence of serial CB_COMPOUND requests so" [1 keyword lines: L29368] | SHOULD (SHOULD 1) | S | N: the server sends only CB_NULL, CB_SEQUENCE and CB_RECALL_SLOT (recall.rs:259-263); this callback is never sent | - | gate: RCL sees only the three ops | n | - | covered (inapplicable; gate rows CB26, PN11) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| CA04 | §20.5.4 IMPLEMENTATION: "delegation request, the server MAY process it at the expense of the" [2 keyword lines: L29482, L29484] | MAY (MAY 2) | C | client-only (all 2 keyword line(s) bind the client) | - | gate: RCL sees only the three ops | n | - | covered (inapplicable; gate rows CB26, PN11) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| CA05 | §20.6.3 DESCRIPTION: "type of recallable object, NFS4ERR_INVAL MUST be returned. When a" [2 keyword lines: L29589, L29591] | MUST (MUST 1, MUST NOT 1) | S/C | N (1 server-side line(s)): the server sends only CB_NULL, CB_SEQUENCE and CB_RECALL_SLOT (recall.rs:259-263); this callback is never sent; client-only (1 line(s)) | - | gate: RCL sees only the three ops | n | - | covered (inapplicable; gate rows CB26, PN11) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| CA06 | §20.12.3 DESCRIPTION: "pending I/O. After pending I/O is complete, the client SHOULD get" [3 keyword lines: L30011, L30016, L30031] | MUST (SHOULD 1, MUST NOT 2) | S/C | N (2 server-side line(s)): the server sends only CB_NULL, CB_SEQUENCE and CB_RECALL_SLOT (recall.rs:259-263); this callback is never sent; client-only (1 line(s)) | - | gate: RCL sees only the three ops | n | - | covered (inapplicable; gate rows CB26, PN11) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |
| CA07 | §20.2.4 IMPLEMENTATION: "The client SHOULD reply to the callback immediately. Replying does" [1 keyword lines: L29103] | SHOULD (SHOULD 1) | C | client-only (all 1 keyword line(s) bind the client) | - | gate: RCL sees only the three ops | n | - | covered (inapplicable; gate rows CB26, PN11) Evidence: n/a, inapplicable section row (the capability is absent; the gate rows carry the refusal evidence). |

## 4. Suspected bugs, ranked

Severity classes follow the brief: data loss, security, tenant isolation,
protocol violation. None of the six is data loss or tenant isolation. Bugs
already found by the other lanes that this audit touches are listed at the
end, not restated.

### R-1 (protocol violation, MUST; product decision needed) RPCSEC_GSS krb5 and krb5p are refused, and the default build has no RPCSEC_GSS at all

Rule: RFC 8881 §2.2.1.1.1.1 (L947) "NFSv4.1 servers MUST support RPCSEC_GSS
integrity, authentication and privacy"; §2.2.1.1.1.2.1 (L974-992) "the server
MUST support krb5, krb5i and krb5p". Row RC22.

Evidence: `crates/glidenfs/Cargo.toml:13-14` makes `krb5i` an optional
feature; without it every non-AUTH_SYS flavor gets AUTH_ERROR BADCRED
(`rpc.rs:155-190`). With it `rpc/krb5i.rs:329-331` returns `Failure::Weak`
(AUTH_TOOWEAK) for any service other than integrity, so rpc_gss_svc_none
(krb5) and rpc_gss_svc_privacy (krb5p) are refused. `verify/protocol.md:1054`
already says krb5 and krb5p still need exercising, and the lead's decision D1
scopes grants to krb5i plus the attested transport.

Failing-test sketch, from the RFC: on a build with `--features krb5i`, establish
an RPCSEC_GSS context for a valid principal, then send a DATA call with
`rpc_gss_svc_none` and a second with `rpc_gss_svc_privacy`, each carrying
COMPOUND(SEQUENCE, PUTROOTFH, GETFH). RFC expectation: both accepted and
answered under the same service. Current: AUTH_TOOWEAK twice. Needs a
decision, not a fix: either implement krb5/krb5p or record a deviation in
`verify/protocol.md` with the lead's sign-off.

### R-2 (protocol, medium-low) A legal zero-result CB_COMPOUND error reply closes the backchannel connection

Rule: §19.2.5 lists the replies a client may return with zero operations
(BADXDR, BADCHAR, DELAY, INVAL, MINOR_VERS_MISMATCH, SERVERFAULT,
TOO_MANY_OPS, REP_TOO_BIG, REP_TOO_BIG_TO_CACHE, REQ_TOO_BIG). Rows CB08, CB27.

Evidence: `session/callback/recall.rs:297-301` reads status, tag and result
count, then reads one more word as the first result's opcode and requires 11.
With a count of zero the word is missing and `Input::word` fails with
BAD_XDR; `session/callback/transport.rs:206-209` propagates it with `?`, and
the comment on that line states "The transport closes, and Link::drop may then
requeue the same call". `recall.rs:273-281` then sets `retransmitted` and
returns the stage to Ready, so the identical call is sent again.

Failing-test sketch: callback peer (the trace client in
`wire/backchannel/recall.rs`) answers the first CB_COMPOUND with an accepted
RPC reply whose body is `status = 10008 (DELAY), tag = "", resarray = []`.
RFC expectation: the sender treats it as a failed callback, keeps the path,
and retries later or reports BACKCHANNEL_FAULT; the connection stays open.
Current: BAD_XDR from `receive_recall`, transport closed. Linux comparison
needed (y): Linux nfsd should keep the connection.

### R-3 (protocol, low) MINOR_VERS_MISMATCH does not take precedence over decode errors

Rule: §16.2.3 (L20755-20780) "MINOR_VERS_MISMATCH takes precedence over all
other errors"; the result array must be zero-length. Rows RC04, RC15.

Evidence: `nfs.rs:45` reads the tag with a 1024-byte limit and `nfs.rs:48`
reads the count word before `nfs.rs:54` tests the minor version. A tag over
1024 bytes, or an argument body that ends after minorversion, returns BAD_XDR,
which `rpc.rs:142-145` turns into accepted GARBAGE_ARGS.

Failing-test sketch: COMPOUND with minorversion 0 (or 2) and a 2000-byte
UTF-8 tag, argarray empty. Expected: status 10021, tag echoed, zero results.
Current: GARBAGE_ARGS. Extend `compound_tag_round_trips` (codec.rs:28) to
tags past 1024 with minor != 1. Decision: the tag limit is an implementation
choice; accept it only if the precedence rule is read as covering well-formed
requests.

### R-4 (protocol, low; decision) Bytes after the last operation of a multi-operation COMPOUND are ignored

Rule: §16.2.3 decode rules (the argarray length fixes the operations; extra
bytes are an XDR error, BADXDR or GARBAGE_ARGS). Row RC13.

Evidence: only the SEQUENCE-only compound calls `x.end()` (`nfs.rs:103`); the
loop in `execute` (`nfs.rs:198-280`) never checks that the input is exhausted.

Failing-test sketch: valid COMPOUND(SEQUENCE, PUTROOTFH, GETFH) with four
extra bytes after GETFH. Expected: BADXDR or GARBAGE_ARGS, slot unchanged.
Current: OK. Linux comparison needed (y); if Linux accepts it, record a
decision and drop the row.

Resolved (lane `compound`, lead decision): decode the whole COMPOUND before
executing anything, the §16.2.3 second pass. See the fix log.

### R-5 (protocol, low) SECINFO_NO_NAME with an out-of-range style answers INVAL

Rule: §18.45.1 `secinfo_style4` is an enum {0,1}; §15.1.1.1 BADXDR covers
arguments that do not match the XDR (sessions S-7 is the same shape for
bctsa_dir). Row SN06.

Evidence: `volume.rs:595` `_ => return Err(INVAL)`.

Failing-test sketch: PUTROOTFH, SECINFO_NO_NAME with style 2, 4 and 0xffffffff.
Expected: 10036 (BADXDR). Current: 22 (INVAL). Linux comparison needed (y).

### R-6 (protocol, low) OPEN with an undefined claim type answers NOTSUPP (GRACE before RECLAIM_COMPLETE)

Rule: §18.16.1 `open_claim_type4` is an enum 0..6; a discriminant outside the
enum is an XDR error (BADXDR). Rows DG14, DG15; shares state B4.

Evidence: `volume.rs:691` (`claim != 1 && !complete` -> GRACE) runs before the
match, and `volume.rs:728` `_ => NOTSUPP` covers 2, 3, 5, 6 (defined but
unsupported, correct) and every value >= 7 (undefined).

The same arm answers CLAIM_FH (4) combined with OPEN4_CREATE with NOTSUPP,
because the guard `1 | 4 if matches!(create, Creation::Existing)` fails and
falls to `_`. §18.16.3 (L22925) says a creating OPEN MUST use CLAIM_NULL or a
delegate claim, and names no error; state row ST-O02 expects INVAL and cites
`volume.rs:712-714`, which no longer holds at c8cbc63 (the arm is
`volume.rs:725-728`). INVAL (a client argument error) is the better answer
than NOTSUPP (a missing feature), but this part is a decision, not a MUST.

Failing-test sketch: after RECLAIM_COMPLETE, OPEN with claim type 7, then 0xffffffff.
Expected: BADXDR. Current: NOTSUPP. Before RECLAIM_COMPLETE: GRACE. Linux
comparison needed (y).

### Carried from the other lanes (touched here, not restated)

- locking SB-A2: MAY_NOTIFY_LOCK (0x20) is advertised while CB_NOTIFY_LOCK is
  never sent (`volume.rs:864`). Rule §20.11.3 binds only the "supports" side, so
  the remedy is a decision (implement, or stop setting the flag). Row CB22.
  pynfs CALLBACK1 stays red either way.
- state B4: unsupported delegation claims answer GRACE before RECLAIM_COMPLETE
  (DG14).
- sessions S-4, S-11, SL26, SL27, SQ14-SQ20: the callback flag and window rows
  deferred to this lane. The code is in `session/callback.rs:195-211`; the only
  independent check is the wire BCK and RCL traces. Row CB27 points back; no new
  evidence was produced here, and no flag kernel exists.

### Gaps that are not bugs

Missing tests only: RC01, RC02 (NULL), RC08 (ops 0-2), IL03 (ILLEGAL as first
op without a session), SN05, SN08, SS01, DG03 (claims 3 and 6 after
RECLAIM_COMPLETE), MS01 (absence of fs_locations attributes and MOVED), CB06,
CB15, CB16 (lease renewal by the CB_SEQUENCE reply), OA02, KW03, and the six
inventory rows INV01-INV06.

## 5. Proposed batches

**B1. COMPOUND decode, no VM (one wire-client fixture).** The in-tree
`Fixture` (`nfs/tests.rs`) plus hegel generators in
`tests/properties/codec.rs`: R-3, R-4, R-5, R-6, RC08, RC15, IL03, SN05,
SN08, SS01, DG03. Each is a single request and a status check; the
expectation comes from the RFC rows above. Add the NULL rows RC01 and RC02
(void argument, no unnecessary work) to the same fixture. Linux comparison
only for R-4, R-5 and R-6.

**B2. Callback fixture (one recording).** The trace client in
`wire/backchannel/recall.rs` scripted to answer the recall CB_COMPOUND in
turn with: a zero-result DELAY (R-2), a non-empty tag echo (CB06), a
csr_highest_slotid below csa_highest_slotid (CB15), and a normal success while
the next SEQUENCE is checked for lease renewal (CB16). It is the same
recording the sessions lane needs for SL26, SQ14-SQ20, S-4 and S-11, and it
is the substitute that makes pynfs DELEG5, DELEG6, DELEG7, DSESS9002 and
DSESS9003 provable: credentials on the CB_COMPOUND that carries
CB_RECALL_SLOT after BACKCHANNEL_CTL changes the parameters and on a
replacement session.

**B3. Inventory.** Add ILLEGAL, CB_ILLEGAL, NULL, COMPOUND, CB_NULL and
CB_COMPOUND to `verify/operations.tsv` and the Duvet supplements; add the RFC
8178 line KW03. No test.

**B4. Refusal absence, one OPEN/GETATTR run.** MS01 (fs_locations 24,
fs_locations_info, fs_status, change_policy bits absent from supported_attrs;
no MOVED across a READDIR of the whole export) and the claim-type refusals
DG03 and DG15 share the `declines.rs` OPEN fixture.

**B5. pynfs reruns on the current build.** `--callbacks` (CSESS20, CSESS21),
the identity profile after principal binding lands, and `--case DSESS9006`
replaced by an in-tree test for the LOCK-versus-DESTROY_SESSION race it names.

**B6. Decision, no code.** R-1 (krb5, krb5p): implement, or record the
deviation in `verify/protocol.md` and drop RC22 from the open list.

## 6. Part B: the 266 pynfs tests

No per-test disposition record exists in the repo. The disposition below is
derived from three sources: the group column of `verify/pynfs.tsv`, the
profile table in `verify/suite.md`, and the per-feature notes
(`conditional.md`, `delegation.md`, `layouts.md`, `notify.md`, `identity.md`,
`protection.md`, `courtesy.md`, `results.md` "Pinned profiles and independent
checks"). "Audit rows" uses `=` when an audit row cites the test id (67 tests)
and `~` when only a family range could be assigned from the test's
description (199 tests); for `~` rows the family range is where a reader
should look, not a claim that a row asserts the test. "Required PASS on both
fixtures" means the verifier demands one PASS for every selected id on Linux
nfsd and on GlideNFS (`suite.md` "Live comparison").

Summary of the derived dispositions.

| class | tests | justified |
| --- | ---: | --- |
| Required PASS on both fixtures (smoke 15, baseline 86, expanded 6, extended 7, lease 5, tree 16, special 3, special-nodes 2, cross-fs 1, errors 9, session-errors 7, utf8 3, xdr 3, binding 1, reboot 11, COUR7, CSESS22, CSESS29, EID1b; DELEG4 and DELEG9 are inside baseline and extended) | 179 | yes |
| Identity profile, GlideNFS red because principals are not compared (CSESS9, CSESS6, EID5e, EID5g, EID6g) | 5 | yes, true bug B-1 / SB-T2 / S-6 |
| Identity profile PASS (CSESS10, EID5a, EID5c, EID6a, EID6c, EID6e) | 6 | yes, cannot prove separation under AUTH_SYS |
| Red by design (EID50, CSESS16, CSESS16a, COUR1, CALLBACK1) | 5 | yes |
| Inapplicable: minor version 2 (18), pNFS (36 plus FFLG2 = 37), delegation grants (8) | 63 | yes |
| Incomplete (DELEG5, DELEG6, DELEG7, DSESS9002, DSESS9003, DSESS9006) | 6 | partial, see below |
| Stale (CSESS20, CSESS21: candidate predates the callback lane) | 2 | rerun needed |

The classes sum to 266.

Missing dispositions: **0**. There is no per-test disposition column, so all
266 are derived from group and profile, and every group has an explicit
profile or a documented standalone treatment. Unjustified: **0**. Incomplete
or stale: **8** (DELEG5, DELEG6, DELEG7, DSESS9002, DSESS9003, DSESS9006;
CSESS20, CSESS21). The first five are justified as inapplicable for
delegation grants but leave callback credentials and replacement-session
behavior on the CB_COMPOUND path unproven (batch B2 supplies the substitute).
DSESS9006 is an upstream stub (the pinned body only calls `new_client_session`),
so it produces no evidence about the LOCK-versus-DESTROY_SESSION race its name
describes. CSESS20 and CSESS21 recorded 0/2 on the 2026-12-18 candidate
(backchannel flag clear); the callback lane has landed since.

Tests a fixed bug would flip: CSESS9, CSESS6, EID5e, EID5g, EID6g (principal
binding, B-1 / SB-T2 / S-6); CSESS20, CSESS21 (rerun on the current build);
CALLBACK1 (only by implementing CB_NOTIFY_LOCK; clearing the 0x20 flag does not
flip it); COUR1 (a decision on renewal after expiry, ST-L04); EID50 (SP4_SSV).
Tests a fix must keep green: SEQ8 (S-5), PUTFH2 (SB-T7), REBT4a-4c (B-2, B-9).

Outside the 266: the pinned registry source holds 30 more codes in modules the
driver does not list (`LOOK1`-`LOOK9`, `LOOK5a`-`LOOK5s`, `LOOKDIR` and the
other `LOOK*` fixtures, `HOME`, `DEBUG1`, `LAYOUT1`, `LAYOUT2`, `OPEN200`,
`OPEN400`, `XXX1`, `XXX2`, `EID1a`). I did not establish why `--showcodesflags`
omits them. One matters: `LOOK5a` (LOOKUP with a symlink current filehandle
expects SYMLINK) would flip under namespace NB-1 if it were run.


| code | upstream test | group | repo disposition | audit rows | justified | flips or is touched by |
| --- | --- | --- | --- | --- | --- | --- |
| ALLOC1 | st_sparse.testAllocateSupported | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder RC03 (minor 2 refused) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| ALLOC2 | st_sparse.testAllocateStateidZero | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder RC03 (minor 2 refused) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| ALLOC3 | st_sparse.testAllocateStateidOne | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder RC03 (minor 2 refused) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| BLOCK1 | st_block.testStateid1 | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| BLOCK2 | st_block.testStateid2 | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| BLOCK3 | st_block.testEmptyCommit | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| BLOCK4 | st_block.testSplitCommit | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| CALLBACK1 | st_callback.testCbNotifyLockExpiredClient | callbacks | Standalone; fails unconditionally on both (upstream `fail("Did not receive CB_NOTIFY_LOCK")`); needs a manual expiry helper | = LK-57 | yes (red by design; §20.11 is OPTIONAL and the test ignores MAY_NOTIFY_LOCK) | only an implementation of CB_NOTIFY_LOCK (SB-A2 remedy); clearing flag 0x20 does not flip it |
| COMP1 | st_compound.testZeroOps | smoke | smoke (default); required PASS on both fixtures | ~ remainder RC09, RC14 | yes | - |
| COMP2 | st_compound.testGoodTag | smoke | smoke (default); required PASS on both fixtures | ~ remainder RC09, RC14 | yes | - |
| COMP3 | st_compound.testBadTags | negative | `--utf8`; required PASS on both fixtures | = NL-04 | yes | - |
| COMP4a | st_compound.testInvalidMinor | errors | `--errors`; required PASS on both fixtures | ~ remainder RC03, RC04 | yes | - |
| COMP4b | st_compound.testInvalidMinor2 | errors | `--errors`; required PASS on both fixtures | ~ remainder RC03, RC04 | yes | - |
| COMP5 | st_compound.testUndefined | xdr | `--xdr`; required PASS on both fixtures | ~ remainder RC07, IL01-IL03 | yes | - |
| COPY5 | st_copy.testZeroLengthCopy | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder RC03 (minor 2 refused) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| COUR1 | st_courtesy.testLockSleepLockU | courtesy | Wired: verify/evidence/remainder.toml row COUR1, case `remainder_courtesy`, verified against Linux and GlideNFS | = remainder COUR1 | yes (recorded, with the tamper controls red) | - |
| COUR2 | st_courtesy.testLockSleepLock | lease | Wired: verify/evidence/remainder.toml row COUR2, case `remainder_courtesy`, verified against Linux and GlideNFS | = remainder COUR2 | yes (recorded, with the tamper controls red) | - |
| COUR3 | st_courtesy.testShareReservation00 | lease | Wired: verify/evidence/remainder.toml row COUR3, case `remainder_courtesy`, verified against Linux and GlideNFS | = remainder COUR3 | yes (recorded, with the tamper controls red) | - |
| COUR4 | st_courtesy.testShareReservationDB01 | extended | Wired: verify/evidence/remainder.toml row COUR4, case `remainder_courtesy`, verified against Linux and GlideNFS | = remainder COUR4 | yes (recorded, with the tamper controls red) | - |
| COUR5 | st_courtesy.testShareReservationDB02 | lease | Wired: verify/evidence/remainder.toml row COUR5, case `remainder_courtesy`, verified against Linux and GlideNFS | = remainder COUR5 | yes (recorded, with the tamper controls red) | - |
| COUR6 | st_courtesy.testShareReservationDB03 | lease | Wired: verify/evidence/remainder.toml row COUR6, case `remainder_courtesy`, verified against Linux and GlideNFS | = remainder COUR6 | yes (recorded, with the tamper controls red) | - |
| COUR7 | st_courtesy.testExpiringManyClients | stress | Wired: verify/evidence/remainder.toml row COUR7, case `remainder_courtesy`, verified against Linux and GlideNFS | = remainder COUR7 | yes (recorded, with the tamper controls red) | - |
| CSESS1 | st_create_session.testSupported1 | smoke | smoke (default); required PASS on both fixtures | ~ sessions CS1-CS28 | yes | - |
| CSESS10 | st_create_session.testPrincipalCollision2 | cross-principal | Identity profile; PASS on both (single AUTH_SYS identity) | ~ sessions CS1-CS28 | yes (cannot prove caller separation; krb5i grant tests cover it) | - |
| CSESS15 | st_create_session.testBadFlag | session-errors | `--session-errors`; required PASS on both fixtures | = CS8 | yes | Evidence: n/a, no sentence of RFC 8881 requires NFS4ERR_INVAL for undefined csa_flags bits, so there is nothing to decide. |
| CSESS16 | st_create_session.testCbSecParms | GSS | Wired: verify/evidence/remainder.toml row CSESS16, case `remainder_cbparms`, verified against Linux and GlideNFS; Linux deviation declared (nfsd4_decode_gss_cb_handles4 ignores the handles) | = remainder CSESS16 | yes (recorded, with the tamper controls red) | - |
| CSESS16a | st_create_session.testCbSecParmsDec | GSS | Wired: verify/evidence/remainder.toml row CSESS16a, case `remainder_cbparms`, verified against Linux and GlideNFS; Linux deviation declared (nfsd4_decode_gss_cb_handles4 ignores the handles) | = remainder CSESS16a | yes (recorded, with the tamper controls red) | - |
| CSESS17 | st_create_session.testRdmaArray0 | normal | `--baseline`; required PASS on both fixtures | = CS26 | yes | - |
| CSESS18 | st_create_session.testRdmaArray1 | normal | `--baseline`; required PASS on both fixtures | ~ sessions CS1-CS28 | yes | - |
| CSESS19 | st_create_session.testRdmaArray2 | xdr | `--xdr`; required PASS on both fixtures | ~ sessions CS1-CS28 | yes | - |
| CSESS2 | st_create_session.testSupported2 | normal | `--baseline`; required PASS on both fixtures | ~ sessions CS1-CS28 | yes | - |
| CSESS20 | st_create_session.testCallbackProgram | callbacks | `--callbacks` probe: 0/2 on Linux (flag set, no CB_NULL in 10 s) and 0/2 on GlideNFS (flag clear); candidate predates the callback lane | = CS12 | yes for Linux red; stale for GlideNFS: rerun on the current build | callback lane (BCK now observes CB_NULL); rerun may turn GlideNFS green |
| CSESS200 | st_create_session.testManyClients | normal | `--baseline`; required PASS on both fixtures | ~ sessions CS1-CS28 | yes | - |
| CSESS21 | st_create_session.testCallbackVersion | callbacks | `--callbacks` probe: 0/2 on Linux (flag set, no CB_NULL in 10 s) and 0/2 on GlideNFS (flag clear); candidate predates the callback lane | ~ sessions CS12; remainder CB01 | yes for Linux red; stale for GlideNFS: rerun on the current build | callback lane (BCK now observes CB_NULL); rerun may turn GlideNFS green |
| CSESS22 | st_create_session.testMaxreqs | stress | `--session-limits`; PASS on both | ~ sessions CS1-CS28 | yes | - |
| CSESS23 | st_create_session.testNotOnlyOp | normal | `--baseline`; required PASS on both fixtures | = CS1 | yes | - |
| CSESS24 | st_create_session.testCsr_sequence | normal | `--baseline`; required PASS on both fixtures | ~ sessions CS1-CS28 | yes | - |
| CSESS25 | st_create_session.testTooSmallMaxRS | normal | `--baseline`; required PASS on both fixtures | = CS11 | yes | - |
| CSESS26 | st_create_session.testRepTooBig | normal | `--baseline`; required PASS on both fixtures | ~ sessions CS1-CS28 | yes | - |
| CSESS27 | st_create_session.testRepTooBigToCache | normal | `--baseline`; required PASS on both fixtures | ~ sessions CS1-CS28 | yes | - |
| CSESS28 | st_create_session.testTooSmallMaxReq | normal | `--baseline`; required PASS on both fixtures | ~ sessions CS1-CS28 | yes | Evidence: n/a, the RFC 8881 §18.36.3 sentence that asks for NFS4ERR_TOOSMALL names ca_maxresponsesize, not ca_maxrequestsize, which this test sets. |
| CSESS29 | st_create_session.testDRCMemLeak | stress | `--session-limits`; PASS on both | = CS17 | yes | - |
| CSESS2b | st_create_session.testSupported2b | normal | `--baseline`; required PASS on both fixtures | ~ sessions CS1-CS28 | yes | - |
| CSESS3 | st_create_session.testNoExchange | session-errors | `--session-errors`; required PASS on both fixtures | = CS14 | yes | - |
| CSESS4 | st_create_session.testContrivedReplay | normal | `--baseline`; required PASS on both fixtures | ~ sessions CS1-CS28 | yes | - |
| CSESS5 | st_create_session.testReplay1 | smoke | smoke (default); required PASS on both fixtures | ~ sessions CS1-CS28 | yes | - |
| CSESS5a | st_create_session.testReplay1a | normal | `--baseline`; required PASS on both fixtures | ~ sessions CS1-CS28 | yes | - |
| CSESS5b | st_create_session.testReplay1b | normal | `--baseline`; required PASS on both fixtures | ~ sessions CS1-CS28 | yes | - |
| CSESS6 | st_create_session.testReplay2 | cross-principal | Wired: verify/evidence/remainder.toml row CSESS6, case `remainder_principals`, verified against Linux and GlideNFS | = remainder CSESS6 | yes (recorded, with the tamper controls red) | - |
| CSESS7 | st_create_session.testBadSeqnum1 | normal | `--baseline`; required PASS on both fixtures | ~ sessions CS1-CS28 | yes | - |
| CSESS8 | st_create_session.testBadSeqnum2 | normal | `--baseline`; required PASS on both fixtures | ~ sessions CS1-CS28 | yes | - |
| CSESS9 | st_create_session.testPrincipalCollision1 | cross-principal | Wired: verify/evidence/remainder.toml row CSESS9, case `remainder_principals`, verified against Linux and GlideNFS | = remainder CSESS9 | yes (recorded, with the tamper controls red) | - |
| CSID1 | st_current_stateid.testOpenAndClose | normal | `--baseline`; required PASS on both fixtures | = ST-S15, R-13 | yes | - |
| CSID10 | st_current_stateid.testOpenSaveFHLookupRestoreFHClose | normal | `--baseline`; required PASS on both fixtures | = ST-S19, R-13 | yes | - |
| CSID2 | st_current_stateid.testLockLockU | normal | `--baseline`; required PASS on both fixtures | = LK-40, LK-41 | yes | - |
| CSID3 | st_current_stateid.testOpenWriteClose | normal | `--baseline`; required PASS on both fixtures | = W-10 | yes | - |
| CSID4 | st_current_stateid.testLockWriteLocku | normal | `--baseline`; required PASS on both fixtures | = LK-40, LK-41, W-10 | yes | - |
| CSID5 | st_current_stateid.testOpenLookupClose | normal | `--baseline`; required PASS on both fixtures | ~ state ST-S15..ST-S19 (current stateid) | yes | - |
| CSID6 | st_current_stateid.testCloseNoStateid | normal | `--baseline`; required PASS on both fixtures | ~ state ST-S15..ST-S19 (current stateid) | yes | - |
| CSID7 | st_current_stateid.testOpenLayoutGet | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ state ST-S15..ST-S19; remainder PN09 | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| CSID8 | st_current_stateid.testOpenSetattr | normal | `--baseline`; required PASS on both fixtures | ~ state ST-S15..ST-S19 (current stateid) | yes | - |
| CSID9 | st_current_stateid.testOpenFreestateidClose | normal | `--baseline`; required PASS on both fixtures | = ST-F05, ST-F13, LK-46 | yes | - |
| DELEG1 | st_delegation.testReadDeleg | delegation | Standalone; no GlideNFS grant, no positive result (delegation.md) | ~ remainder DG02, DG12, CB26; state ST-O21..ST-O25, ST-O30 | yes (inapplicable: §18.16.3 grants are optional; OPEN returns NONE/NONE_EXT, volume.rs:866-870) | - |
| DELEG2 | st_delegation.testWriteDeleg | delegation | Standalone; no GlideNFS grant, no positive result (delegation.md) | ~ remainder DG02, DG12, CB26; state ST-O21..ST-O25, ST-O30 | yes (inapplicable: §18.16.3 grants are optional; OPEN returns NONE/NONE_EXT, volume.rs:866-870) | - |
| DELEG23 | st_delegation.testServerSelfConflict3 | delegation | Standalone; no GlideNFS grant, no positive result (delegation.md) | ~ remainder DG02, DG12, CB26; state ST-O21..ST-O25, ST-O30 | yes (inapplicable: §18.16.3 grants are optional; OPEN returns NONE/NONE_EXT, volume.rs:866-870) | - |
| DELEG24 | st_delegation.testCbGetattrNoChange | delegation | Standalone; no GlideNFS grant, no positive result (delegation.md) | ~ remainder DG02, DG12, CB26; state ST-O21..ST-O25, ST-O30 | yes (inapplicable: §18.16.3 grants are optional; OPEN returns NONE/NONE_EXT, volume.rs:866-870) | - |
| DELEG25 | st_delegation.testCbGetattrWithChange | delegation | Standalone; no GlideNFS grant, no positive result (delegation.md) | ~ remainder DG02, DG12, CB26; state ST-O21..ST-O25, ST-O30 | yes (inapplicable: §18.16.3 grants are optional; OPEN returns NONE/NONE_EXT, volume.rs:866-870) | - |
| DELEG26 | st_delegation.testDelegReadAfterClose | delegation | Standalone; no GlideNFS grant, no positive result (delegation.md) | ~ remainder DG02, DG12, CB26; state ST-O21..ST-O25, ST-O30 | yes (inapplicable: §18.16.3 grants are optional; OPEN returns NONE/NONE_EXT, volume.rs:866-870) | - |
| DELEG3 | st_delegation.testAnyDeleg | delegation | Standalone; no GlideNFS grant, no positive result (delegation.md) | ~ remainder DG02, DG12, CB26; state ST-O21..ST-O25, ST-O30 | yes (inapplicable: §18.16.3 grants are optional; OPEN returns NONE/NONE_EXT, volume.rs:866-870) | - |
| DELEG4 | st_delegation.testNoDeleg | normal | `--baseline`; PASS on both | ~ remainder DG02, DG12, CB26; state ST-O21..ST-O25, ST-O30 | yes | - |
| DELEG5 | st_delegation.testCBSecParms | delegation | Wired: verify/evidence/remainder.toml row DELEG5, case `remainder_deleg5`, verified against Linux and GlideNFS | = remainder DELEG5 | yes (recorded, with the tamper controls red) | - |
| DELEG6 | st_delegation.testCBSecParmsNull | delegation | Wired: verify/evidence/remainder.toml row DELEG6, case `remainder_deleg6`, verified against Linux and GlideNFS | = remainder DELEG6 | yes (recorded, with the tamper controls red) | - |
| DELEG7 | st_delegation.testCBSecParmsChange | delegation | Wired: verify/evidence/remainder.toml row DELEG7, case `remainder_deleg7`, verified against Linux and GlideNFS | = remainder DELEG7 | yes (recorded, with the tamper controls red) | - |
| DELEG8 | st_delegation.testDelegRevocation | delegation | Standalone; no GlideNFS grant, no positive result (delegation.md) | = ST-F08 | yes (inapplicable: §18.16.3 grants are optional; OPEN returns NONE/NONE_EXT, volume.rs:866-870) | - |
| DELEG9 | st_delegation.testWriteOpenvsReadDeleg | extended | `--extended`; PASS on both (read delegation refused during a conflicting write open) | ~ remainder DG02, DG12, CB26; state ST-O21..ST-O25, ST-O30 | yes | - |
| DESCID1 | st_destroy_clientid.testSupported | normal | `--baseline`; required PASS on both fixtures | ~ sessions CL29-CL35 (§18.50) | yes | - |
| DESCID2 | st_destroy_clientid.testDestroyCIDWS | normal | `--baseline`; required PASS on both fixtures | ~ sessions CL29-CL35 (§18.50) | yes | - |
| DESCID3 | st_destroy_clientid.testDestroyBadCIDWS | normal | `--baseline`; required PASS on both fixtures | = CL34 | yes | - |
| DESCID4 | st_destroy_clientid.testDestroyBadCIDIS | normal | `--baseline`; required PASS on both fixtures | ~ sessions CL29-CL35 (§18.50) | yes | - |
| DESCID5 | st_destroy_clientid.testDestroyCIDSessionB | normal | `--baseline`; required PASS on both fixtures | ~ sessions CL29-CL35 (§18.50) | yes | - |
| DESCID6 | st_destroy_clientid.testDestroyCIDCSession | normal | `--baseline`; required PASS on both fixtures | ~ sessions CL29-CL35 (§18.50) | yes | - |
| DESCID7 | st_destroy_clientid.testDestroyCIDNotOnly | normal | `--baseline`; required PASS on both fixtures | = CL33 | yes | - |
| DESCID8 | st_destroy_clientid.testDestroyCIDTwice | normal | `--baseline`; required PASS on both fixtures | ~ sessions CL29-CL35 (§18.50) | yes | - |
| DSESS1 | st_destroy_session.testDestroyBasic | smoke | smoke (default); required PASS on both fixtures | ~ sessions DS1-DS8 | yes | - |
| DSESS9001 | st_destroy_session.testDestroy | binding | `--binding`; GlideNFS 1/1, Linux 0/1; verifier adds the intervening SEQUENCE check | = DS3 | yes (§18.37.3, §15.2) | S-7 (invalid bctsa_dir answers INVAL) does not touch it |
| DSESS9002 | st_destroy_session.testDestroy2 | delegation | Wired: verify/evidence/remainder.toml row DSESS9002, case `remainder_dsess9002`, verified against Linux and GlideNFS | = remainder DSESS9002 | yes (recorded, with the tamper controls red) | - |
| DSESS9003 | st_destroy_session.testDestroy3 | delegation | Standalone; no GlideNFS grant, no positive result (delegation.md) | ~ sessions DS*; remainder CB03-CB17, DG02 | covered by substitute: `session/callback/credentials.rs::an_unanswered_callback_does_not_stop_the_new_session_from_getting_one` (CB_RECALL_SLOT carries the credentials; GlideNFS grants no delegation, so CB_RECALL is not sent) | - |
| DSESS9004 | st_destroy_session.testDestoryNotFinalOps | normal | `--baseline`; required PASS on both fixtures | = DS6 | yes | - |
| DSESS9005 | st_destroy_session.testDestoryNotSoleOps | normal | `--baseline`; required PASS on both fixtures | ~ sessions DS1-DS8 | yes | - |
| DSESS9006 | st_destroy_session.testDestroyLockConfRace | stub | Standalone; the pinned body only calls new_client_session, no assertion | ~ sessions DS1-DS8 | incomplete: stub gives no evidence; the LOCK-versus-DESTROY_SESSION race it names is unproven by anything | covered in-process: `nfs/tests.rs::destroying_a_session_waits_for_a_running_request_and_keeps_the_clients_state` (the upstream body is a stub; the race it names is DESTROY_SESSION against a running request: DELAY until it finishes, client state untouched per 18.37.3) |
| EID1 | st_exchange_id.testSupported | smoke | smoke (default); required PASS on both fixtures | ~ sessions CL1-CL35 | yes | - |
| EID1b | st_exchange_id.testSupported2 | pNFS | `--session-errors`; role-flag check, PASS on both | = CL8 | yes | - |
| EID2 | st_exchange_id.testNoImplId | normal | `--baseline`; required PASS on both fixtures | = CL12 | yes | - |
| EID3 | st_exchange_id.testLongArray | xdr | `--xdr`; required PASS on both fixtures | ~ sessions CL1-CL35 | yes | - |
| EID4 | st_exchange_id.testBadFlags | session-errors | `--session-errors`; required PASS on both fixtures | = CL3 | yes | - |
| EID50 | st_exchange_id.testSSV | GSS | `--protection`; fails on both (no SP4_SSV, SET_SSV INVAL); upstream failure preserved | ~ sessions SP1-SP3; remainder SS02-SS04 | yes (red by design: SP4_NONE only) | an SP4_SSV implementation |
| EID5a | st_exchange_id.testNoUpdate000 | cross-principal | Wired: verify/evidence/remainder.toml row EID5a, case `remainder_principals`, verified against Linux and GlideNFS | = remainder EID5a | yes (recorded, with the tamper controls red) | - |
| EID5b | st_exchange_id.testNoUpdate001 | normal | `--baseline`; required PASS on both fixtures | ~ sessions CL1-CL35 | yes | - |
| EID5c | st_exchange_id.testNoUpdate010 | cross-principal | Wired: verify/evidence/remainder.toml row EID5c, case `remainder_principals`, verified against Linux and GlideNFS | = remainder EID5c | yes (recorded, with the tamper controls red) | - |
| EID5d | st_exchange_id.testNoUpdate011 | normal | `--baseline`; required PASS on both fixtures | ~ sessions CL1-CL35 | yes | - |
| EID5e | st_exchange_id.testNoUpdate100 | cross-principal | Wired: verify/evidence/remainder.toml row EID5e, case `remainder_principals`, verified against Linux and GlideNFS | = remainder EID5e | yes (recorded, with the tamper controls red) | - |
| EID5f | st_exchange_id.testNoUpdate101 | normal | `--baseline`; required PASS on both fixtures | ~ sessions CL1-CL35 | yes | - |
| EID5fb | st_exchange_id.testNoUpdate101b | normal | `--baseline`; required PASS on both fixtures | ~ sessions CL1-CL35 | yes | - |
| EID5g | st_exchange_id.testNoUpdate110 | cross-principal | Wired: verify/evidence/remainder.toml row EID5g, case `remainder_principals`, verified against Linux and GlideNFS | = remainder EID5g | yes (recorded, with the tamper controls red) | - |
| EID5h | st_exchange_id.testNoUpdate111 | normal | `--baseline`; required PASS on both fixtures | ~ sessions CL1-CL35 | yes | - |
| EID6 | st_exchange_id.testUpdateNonexistant | normal | `--baseline`; required PASS on both fixtures | ~ sessions CL1-CL35 | yes | - |
| EID6a | st_exchange_id.testUpdate000 | cross-principal | Wired: verify/evidence/remainder.toml row EID6a, case `remainder_principals`, verified against Linux and GlideNFS | = remainder EID6a | yes (recorded, with the tamper controls red) | - |
| EID6b | st_exchange_id.testUpdate001 | normal | `--baseline`; required PASS on both fixtures | ~ sessions CL1-CL35 | yes | - |
| EID6c | st_exchange_id.testUpdate010 | cross-principal | Wired: verify/evidence/remainder.toml row EID6c, case `remainder_principals`, verified against Linux and GlideNFS | = remainder EID6c | yes (recorded, with the tamper controls red) | - |
| EID6d | st_exchange_id.testUpdate011 | normal | `--baseline`; required PASS on both fixtures | ~ sessions CL1-CL35 | yes | - |
| EID6e | st_exchange_id.testUpdate100 | cross-principal | Wired: verify/evidence/remainder.toml row EID6e, case `remainder_principals`, verified against Linux and GlideNFS; Linux deviation declared (nfsd4_exchange_id tests the principal before the verifier) | = remainder EID6e | yes (recorded, with the tamper controls red) | - |
| EID6f | st_exchange_id.testUpdate101 | normal | `--baseline`; required PASS on both fixtures | ~ sessions CL1-CL35 | yes | - |
| EID6g | st_exchange_id.testUpdate110 | cross-principal | Wired: verify/evidence/remainder.toml row EID6g, case `remainder_principals`, verified against Linux and GlideNFS | = remainder EID6g | yes (recorded, with the tamper controls red) | - |
| EID6h | st_exchange_id.testUpdate111 | normal | `--baseline`; required PASS on both fixtures | ~ sessions CL1-CL35 | yes | - |
| EID7 | st_exchange_id.testSupported1a | session-errors | `--session-errors`; required PASS on both fixtures | = CL3 | yes | - |
| EID8 | st_exchange_id.testNotOnlyOp | normal | `--baseline`; required PASS on both fixtures | ~ sessions SQ (NOT_ONLY_OP), CL1-CL35 | yes | - |
| EID9 | st_exchange_id.testLeasePeriod | lease | `--lease` (780 s cap per side); PASS on both | = ST-L08 | yes | Evidence: n/a, the SHOULD concerns lease expiry, which needs a wait of a whole lease on both peers and is not recorded in this round. |
| FFGDI1 | st_flex.testFlexGetDevInfo | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLA1 | st_flex.testFlexLayoutTestAccess | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLG2 | st_flex.testFlexLayoutStress | stress | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLOOS | st_flex.testFlexLayoutOldSeqid | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLOR1 | st_flex.testFlexLayoutReturnFile | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLOR100 | st_flex.testFlexLayoutReturn100 | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLORACCESSREAD | st_flex.testFlexLayoutReturnAccessRead | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLORACCESSWRITE | st_flex.testFlexLayoutReturnAccessWrite | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLORDELAYREAD | st_flex.testFlexLayoutReturnDelayRead | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLORDELAYWRITE | st_flex.testFlexLayoutReturnDelayWrite | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLORFBIG | st_flex.testFlexLayoutReturnFbigRead | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLORFBIGWRITE | st_flex.testFlexLayoutReturnFbigWrite | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLORIOREAD | st_flex.testFlexLayoutReturnIoRead | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLORIOWRITE | st_flex.testFlexLayoutReturnIoWrite | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLORNOSPC | st_flex.testFlexLayoutReturnNospcRead | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLORNOSPCWRITE | st_flex.testFlexLayoutReturnNospcWrite | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLORNXIOREAD | st_flex.testFlexLayoutReturnNxioRead | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLORNXIOWRITE | st_flex.testFlexLayoutReturnNxioWrite | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLORSERVERFAULTREAD | st_flex.testFlexLayoutReturnServerFaultRead | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLORSERVERFAULTWRITE | st_flex.testFlexLayoutReturnServerFaultWrite | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLORSTALEREAD | st_flex.testFlexLayoutReturnStaleRead | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLORSTALEWRITE | st_flex.testFlexLayoutReturnStaleWrite | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLS1 | st_flex.testFlexLayoutStatsSmall | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| FFLS2 | st_flex.testFlexLayoutStatsReset | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| FFLS3 | st_flex.testFlexLayoutStatsStraight | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| FFLS4 | st_flex.testFlexLayoutStatsOverflow | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| FFST1 | st_flex.testStateid1 | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN01, PA (layout-type rules, §13) | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| GETDINFO1 | st_getdevicelist.testGetDevInfo | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN06 | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| GETDLIST1 | st_getdevicelist.testGetDevList | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN07 | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| GETLAYOUT1 | st_getdevicelist.testGetLayout | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN09 | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| GETLAYOUT100 | st_getdevicelist.testEMCGetLayout | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN09 | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| LAYOUTCOMMIT1 | st_getdevicelist.testLayoutCommit | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN08 | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| LAYOUTRET1 | st_getdevicelist.testLayoutReturnFile | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN10 | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| LAYOUTRET2 | st_getdevicelist.testLayoutReturnFsid | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN10 | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| LAYOUTRET3 | st_getdevicelist.testLayoutReturnAll | pNFS | Standalone; stops before any grant (layouts.md, NON_PNFS) | ~ remainder PN10 | yes (inapplicable: §13.1 / L15698; EXCHANGE_ID answers NON_PNFS, session.rs:42,439) | - |
| LKPP1a | st_lookupp.testLink | extended | `--extended`; required PASS on both fixtures | ~ namespace NL-11..NL-22 (LOOKUPP) | yes | - |
| LKPP1b | st_lookupp.testBlock | tree | `--tree`; required PASS on both fixtures | ~ namespace NL-11..NL-22 (LOOKUPP) | yes | Evidence: n/a, the CREATE of NF4BLK and NF4CHR is recorded (steps r4-mkblk and r4-mkchr of the remainder case) and Linux nfsd answers PERM and GlideNFS answers BADTYPE, so no device node exists on either peer to act on. |
| LKPP1c | st_lookupp.testChar | tree | `--tree`; required PASS on both fixtures | ~ namespace NL-11..NL-22 (LOOKUPP) | yes | Evidence: n/a, the CREATE of NF4BLK and NF4CHR is recorded (steps r4-mkblk and r4-mkchr of the remainder case) and Linux nfsd answers PERM and GlideNFS answers BADTYPE, so no device node exists on either peer to act on. |
| LKPP1d | st_lookupp.testLookupp | normal | `--baseline`; required PASS on both fixtures | = NL-20 | yes | - |
| LKPP1f | st_lookupp.testFifo | tree | `--tree`; required PASS on both fixtures | ~ namespace NL-11..NL-22 (LOOKUPP) | yes | - |
| LKPP1r | st_lookupp.testFile | seeded | `--expanded`; required PASS on both fixtures | = NL-22 | yes | - |
| LKPP1s | st_lookupp.testSock | tree | `--tree`; required PASS on both fixtures | ~ namespace NL-11..NL-22 (LOOKUPP) | yes | - |
| LKPP2 | st_lookupp.testLookuppRoot | normal | `--baseline`; required PASS on both fixtures | = NL-21 | yes | - |
| LKPP3 | st_lookupp.testNoFH | normal | `--baseline`; required PASS on both fixtures | = NF-16 | yes | - |
| LKPP4 | st_lookupp.testXdev | cross-fs | `--cross-fs`; required PASS on both fixtures | = NF-01, NL-11 | yes | Evidence: n/a, the test needs a second file system below the export; the fixture exports one. |
| OPEN1 | st_open.testSupported | smoke | smoke (default); required PASS on both fixtures | ~ state ST-O01..ST-O40 | yes | - |
| OPEN2 | st_open.testServerStateSeqid | smoke | smoke (default); required PASS on both fixtures | = ST-O09 | yes | - |
| OPEN30 | st_open.testReadWrite | smoke | smoke (default); required PASS on both fixtures | = W-10 | yes | - |
| OPEN31 | st_open.testAnonReadWrite | normal | `--baseline`; required PASS on both fixtures | = ST-S12, W-10 | yes | - |
| OPEN6 | st_open.testEXCLUSIVE4AtNameAttribute | normal | `--baseline`; required PASS on both fixtures | ~ state ST-O01..ST-O40 | yes | - |
| OPEN7 | st_open.testOPENClaimFH | normal | `--baseline`; required PASS on both fixtures | ~ state ST-O01..ST-O40 | yes | - |
| OPEN8 | st_open.testCloseWithZeroSeqid | normal | `--baseline`; required PASS on both fixtures | = ST-H10 | yes | - |
| PUTFH1a | st_putfh.testLink | extended | `--extended`; required PASS on both fixtures | = NF-05 | yes | - |
| PUTFH1b | st_putfh.testBlock | tree | `--tree`; required PASS on both fixtures | ~ namespace NF-01..NF-30 | yes | Evidence: n/a, the CREATE of NF4BLK and NF4CHR is recorded (steps r4-mkblk and r4-mkchr of the remainder case) and Linux nfsd answers PERM and GlideNFS answers BADTYPE, so no device node exists on either peer to act on. |
| PUTFH1c | st_putfh.testChar | tree | `--tree`; required PASS on both fixtures | ~ namespace NF-01..NF-30 | yes | Evidence: n/a, the CREATE of NF4BLK and NF4CHR is recorded (steps r4-mkblk and r4-mkchr of the remainder case) and Linux nfsd answers PERM and GlideNFS answers BADTYPE, so no device node exists on either peer to act on. |
| PUTFH1d | st_putfh.testDir | seeded | `--expanded`; required PASS on both fixtures | ~ namespace NF-01..NF-30 | yes | - |
| PUTFH1f | st_putfh.testFifo | tree | `--tree`; required PASS on both fixtures | ~ namespace NF-01..NF-30 | yes | - |
| PUTFH1r | st_putfh.testFile | seeded | `--expanded`; required PASS on both fixtures | ~ namespace NF-01..NF-30 | yes | - |
| PUTFH1s | st_putfh.testSocket | tree | `--tree`; required PASS on both fixtures | ~ namespace NF-01..NF-30 | yes | - |
| PUTFH2 | st_putfh.testBadHandle | session-errors | `--session-errors`; required PASS on both fixtures | = NF-08 | yes | SB-T7 (FHEXPIRED never returned) if the bad-handle status changes |
| REBT1 | st_reboot.testRebootValid | reboot | Wired: verify/evidence/remainder.toml row REBT1, case `remainder_restart`, verified against Linux and GlideNFS | = remainder REBT1 | yes (recorded, with the tamper controls red) | - |
| REBT2a | st_reboot.testRebootWithManyClients | reboot | Wired: verify/evidence/remainder.toml row REBT2a, case `remainder_reboot_2a`, verified against Linux and GlideNFS | = remainder REBT2a | yes (recorded, with the tamper controls red) | - |
| REBT2b | st_reboot.testRebootWithManyManyClients | reboot | Wired: verify/evidence/remainder.toml row REBT2b, case `remainder_reboot_2b`, verified against Linux and GlideNFS | = remainder REBT2b | yes (recorded, with the tamper controls red) | - |
| REBT2c | st_reboot.testRebootWithManyManyManyClients | reboot | Wired: verify/evidence/remainder.toml row REBT2c, case `remainder_reboot_2c`, verified against Linux and GlideNFS | = remainder REBT2c | yes (recorded, with the tamper controls red) | - |
| REBT3a | st_reboot.testDoubleRebootWithManyClients | reboot | Wired: verify/evidence/remainder.toml row REBT3a, case `remainder_reboot_3a`, verified against Linux and GlideNFS | = remainder REBT3a | yes (recorded, with the tamper controls red) | - |
| REBT3b | st_reboot.testDoubleRebootWithManyManyClients | reboot | Wired: verify/evidence/remainder.toml row REBT3b, case `remainder_reboot_3b`, verified against Linux and GlideNFS | = remainder REBT3b | yes (recorded, with the tamper controls red) | - |
| REBT3c | st_reboot.testDoubleRebootWithManyManyManyClients | reboot | Wired: verify/evidence/remainder.toml row REBT3c, case `remainder_reboot_3c`, verified against Linux and GlideNFS | = remainder REBT3c | yes (recorded, with the tamper controls red) | - |
| REBT4a | st_reboot.testRebootWithManyClientsDoubleReclaim | reboot | Wired: verify/evidence/remainder.toml row REBT4a, case `remainder_reboot_4a`, verified against Linux and GlideNFS | = remainder REBT4a | yes (recorded, with the tamper controls red) | - |
| REBT4b | st_reboot.testRebootWithManyManyClientsDoubleReclaim | reboot | Wired: verify/evidence/remainder.toml row REBT4b, case `remainder_reboot_4b`, verified against Linux and GlideNFS | = remainder REBT4b | yes (recorded, with the tamper controls red) | - |
| REBT4c | st_reboot.testRebootWithManyManyManyClientsDoubleReclaim | reboot | Wired: verify/evidence/remainder.toml row REBT4c, case `remainder_reboot_4c`, verified against Linux and GlideNFS | = remainder REBT4c | yes (recorded, with the tamper controls red) | - |
| REBT5 | st_reboot.testRebootWithLateReclaim | reboot | Wired: verify/evidence/remainder.toml row REBT5, case `remainder_late_reclaim`, verified against Linux and GlideNFS | = remainder REBT5 | yes (recorded, with the tamper controls red) | - |
| RECC1 | st_reclaim_complete.testSupported | smoke | smoke (default); required PASS on both fixtures | = ST-K01, ST-K02, G-16 | yes | - |
| RECC2 | st_reclaim_complete.testReclaimAfterRECC | normal | `--baseline`; required PASS on both fixtures | = ST-K04, G-15 | yes | - |
| RECC3 | st_reclaim_complete.testOpenBeforeRECC | normal | `--baseline`; required PASS on both fixtures | = ST-O11, ST-K05, G-09, G-10 | yes | - |
| RECC4 | st_reclaim_complete.testDoubleRECC | normal | `--baseline`; required PASS on both fixtures | = ST-K06, G-18 | yes | - |
| RNM10 | st_rename.testDotsOldname | errors | `--errors`; required PASS on both fixtures | = NC-35 | yes | - |
| RNM11 | st_rename.testDotsNewname | errors | `--errors`; required PASS on both fixtures | = NC-35 | yes | - |
| RNM12 | st_rename.testDirToObj | normal | `--baseline`; required PASS on both fixtures | = NC-31 | yes | - |
| RNM13 | st_rename.testDirToDir | normal | `--baseline`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM14 | st_rename.testFileToDir | normal | `--baseline`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM15 | st_rename.testFileToFile | smoke | smoke (default); required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM16 | st_rename.testDirToFullDir | normal | `--baseline`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM17 | st_rename.testFileToFullDir | normal | `--baseline`; required PASS on both fixtures | = NC-31 | yes | - |
| RNM18 | st_rename.testSelfRenameDir | normal | `--baseline`; required PASS on both fixtures | = NC-33 | yes | - |
| RNM19 | st_rename.testSelfRenameFile | normal | `--baseline`; required PASS on both fixtures | = NC-33 | yes | - |
| RNM1a | st_rename.testValidLink | special | `--special`; required PASS on both fixtures | = NC-30 | yes | - |
| RNM1b | st_rename.testValidBlock | special-node | `--special-nodes`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | Evidence: n/a, the CREATE of NF4BLK and NF4CHR is recorded (steps r4-mkblk and r4-mkchr of the remainder case) and Linux nfsd answers PERM and GlideNFS answers BADTYPE, so no device node exists on either peer to act on. |
| RNM1c | st_rename.testValidChar | special-node | `--special-nodes`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | Evidence: n/a, the CREATE of NF4BLK and NF4CHR is recorded (steps r4-mkblk and r4-mkchr of the remainder case) and Linux nfsd answers PERM and GlideNFS answers BADTYPE, so no device node exists on either peer to act on. |
| RNM1d | st_rename.testValidDir | normal | `--baseline`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM1f | st_rename.testValidFifo | special | `--special`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM1r | st_rename.testValidFile | smoke | smoke (default); required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM1s | st_rename.testValidSocket | special | `--special`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM20 | st_rename.testLinkRename | normal | `--baseline`; required PASS on both fixtures | = NC-33 | yes | - |
| RNM21 | st_rename.testStaleRename | normal | `--baseline`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM2a | st_rename.testSfhLink | extended | `--extended`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM2b | st_rename.testSfhBlock | tree | `--tree`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | Evidence: n/a, the CREATE of NF4BLK and NF4CHR is recorded (steps r4-mkblk and r4-mkchr of the remainder case) and Linux nfsd answers PERM and GlideNFS answers BADTYPE, so no device node exists on either peer to act on. |
| RNM2c | st_rename.testSfhChar | tree | `--tree`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | Evidence: n/a, the CREATE of NF4BLK and NF4CHR is recorded (steps r4-mkblk and r4-mkchr of the remainder case) and Linux nfsd answers PERM and GlideNFS answers BADTYPE, so no device node exists on either peer to act on. |
| RNM2f | st_rename.testSfhFifo | tree | `--tree`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM2r | st_rename.testSfhFile | seeded | `--expanded`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM2s | st_rename.testSfhSocket | tree | `--tree`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM3a | st_rename.testCfhLink | extended | `--extended`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM3b | st_rename.testCfhBlock | tree | `--tree`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | Evidence: n/a, the CREATE of NF4BLK and NF4CHR is recorded (steps r4-mkblk and r4-mkchr of the remainder case) and Linux nfsd answers PERM and GlideNFS answers BADTYPE, so no device node exists on either peer to act on. |
| RNM3c | st_rename.testCfhChar | tree | `--tree`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | Evidence: n/a, the CREATE of NF4BLK and NF4CHR is recorded (steps r4-mkblk and r4-mkchr of the remainder case) and Linux nfsd answers PERM and GlideNFS answers BADTYPE, so no device node exists on either peer to act on. |
| RNM3f | st_rename.testCfhFifo | tree | `--tree`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM3r | st_rename.testCfhFile | seeded | `--expanded`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM3s | st_rename.testCfhSocket | tree | `--tree`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM4 | st_rename.testNoSfh | normal | `--baseline`; required PASS on both fixtures | = NF-16, NC-39 | yes | - |
| RNM5 | st_rename.testNonExistent | normal | `--baseline`; required PASS on both fixtures | ~ namespace NC-30..NC-39 (RENAME) | yes | - |
| RNM6 | st_rename.testZeroLengthOldname | errors | `--errors`; required PASS on both fixtures | = NL-03, NC-35 | yes | - |
| RNM7 | st_rename.testZeroLengthNewname | errors | `--errors`; required PASS on both fixtures | = NL-03, NC-35 | yes | - |
| RNM8 | st_rename.testBadutf8Oldname | negative | `--utf8`; required PASS on both fixtures | = NL-04 | yes | Evidence: n/a, documented departure D-1 (non-UTF-8 names). |
| RNM9 | st_rename.testBadutf8Newname | negative | `--utf8`; required PASS on both fixtures | = NL-04 | yes | Evidence: n/a, documented departure D-1 (non-UTF-8 names). |
| SEC1 | st_secinfo.testSupported | normal | `--baseline`; required PASS on both fixtures | = TI-09 | yes | - |
| SEC2 | st_secinfo.testSupported2 | normal | `--baseline`; required PASS on both fixtures | = TI-09 | yes | - |
| SECNN1 | st_secinfo_no_name.testSupported | normal | `--baseline`; required PASS on both fixtures | = TI-09 | yes | - |
| SECNN2 | st_secinfo_no_name.testSupported2 | normal | `--baseline`; required PASS on both fixtures | ~ remainder SN01-SN04; locking TI-09 | yes | - |
| SECNN3 | st_secinfo_no_name.testSupported3 | normal | `--baseline`; required PASS on both fixtures | ~ remainder SN01-SN04; locking TI-09 | yes | - |
| SECNN4 | st_secinfo_no_name.testSupported4 | normal | `--baseline`; required PASS on both fixtures | ~ remainder SN01-SN04; locking TI-09 | yes | - |
| SEQ1 | st_sequence.testSupported | smoke | smoke (default); required PASS on both fixtures | ~ sessions SQ1-SQ26, SL1-SL37 | yes | - |
| SEQ10b | st_sequence.testReplayCache007 | normal | `--baseline`; required PASS on both fixtures | ~ sessions SQ1-SQ26, SL1-SL37 | yes | - |
| SEQ11 | st_sequence.testOpNotInSession | normal | `--baseline`; required PASS on both fixtures | ~ sessions SQ1-SQ26, SL1-SL37 | yes | - |
| SEQ12 | st_sequence.testSessionidSequenceidSlotid | normal | `--baseline`; required PASS on both fixtures | ~ sessions SQ1-SQ26, SL1-SL37 | yes | - |
| SEQ13 | st_sequence.testBadSequenceidAtSlot | normal | `--baseline`; required PASS on both fixtures | ~ sessions SQ1-SQ26, SL1-SL37 | yes | - |
| SEQ2 | st_sequence.testNotFirst | smoke | smoke (default); required PASS on both fixtures | = SQ1 | yes | - |
| SEQ4 | st_sequence.testImplicitBind | extended | `--extended`; required PASS on both fixtures | ~ sessions SQ1-SQ26, SL1-SL37 | yes | - |
| SEQ5 | st_sequence.testBadSession | session-errors | `--session-errors`; required PASS on both fixtures | ~ sessions SQ1-SQ26, SL1-SL37 | yes | - |
| SEQ6 | st_sequence.testRequestTooBig | session-errors | `--session-errors`; required PASS on both fixtures | ~ sessions SQ1-SQ26, SL1-SL37 | yes | Evidence: n/a, the outcome is a closed connection (Recorder::call_or_closed), which is under review and not built on yet. |
| SEQ7 | st_sequence.testTooManyOps | normal | `--baseline`; required PASS on both fixtures | ~ sessions SQ1-SQ26, SL1-SL37 | yes | - |
| SEQ8 | st_sequence.testBadSlot | normal | `--baseline`; required PASS on both fixtures | ~ sessions SQ1-SQ26, SL1-SL37 | yes | S-5 (BAD_HIGH_SLOT versus BADSLOT order): a fix must keep this PASS |
| SEQ9a | st_sequence.testReplayCache001 | smoke | smoke (default); required PASS on both fixtures | ~ sessions SQ1-SQ26, SL1-SL37 | yes | - |
| SEQ9b | st_sequence.testReplayCache002 | normal | `--baseline`; required PASS on both fixtures | ~ sessions SQ1-SQ26, SL1-SL37 | yes | - |
| SEQ9c | st_sequence.testReplayCache003 | errors | `--errors`; required PASS on both fixtures | ~ sessions SQ1-SQ26, SL1-SL37 | yes | - |
| SEQ9d | st_sequence.testReplayCache004 | errors | `--errors`; required PASS on both fixtures | ~ sessions SQ1-SQ26, SL1-SL37 | yes | - |
| SEQ9e | st_sequence.testReplayCache005 | errors | `--errors`; required PASS on both fixtures | ~ sessions SQ1-SQ26, SL1-SL37 | yes | - |
| SEQ9f | st_sequence.testReplayCache006 | normal | `--baseline`; required PASS on both fixtures | ~ sessions SQ1-SQ26, SL1-SL37 | yes | - |
| TRUNK1 | st_trunking.testTwoSessions | normal | `--baseline`; required PASS on both fixtures | ~ sessions SS1-SS21 (no row names TRUNK1/TRUNK2) | yes | - |
| TRUNK2 | st_trunking.testUseTwoSessions | normal | `--baseline`; required PASS on both fixtures | ~ sessions SS1-SS21 (no row names TRUNK1/TRUNK2) | yes | - |
| VF1r | st_verify.testMandFile | seeded | `--expanded`; required PASS on both fixtures | ~ namespace NV-01..NV-08 | yes | - |
| XATT1 | st_xattr.testGetXattrAttribute | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder RC03 (minor 2 refused) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| XATT10 | st_xattr.testListNoAttrs | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder RC03 (minor 2 refused) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| XATT11 | st_xattr.testListAttrs | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder RC03 (minor 2 refused) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| XATT2 | st_xattr.testGetMissingAttr | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder RC03 (minor 2 refused) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| XATT3 | st_xattr.testCreateNewAttr | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder RC03 (minor 2 refused) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| XATT4 | st_xattr.testCreateNewIfMissingAttr | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder RC03 (minor 2 refused) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| XATT5 | st_xattr.testUpdateOfMissingAttr | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder RC03 (minor 2 refused) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| XATT6 | st_xattr.testExclusiveCreateAttr | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder RC03 (minor 2 refused) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| XATT7 | st_xattr.testUpdateExistingAttr | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder RC03 (minor 2 refused) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| XATT8 | st_xattr.testRemoveNonExistingAttr | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder RC03 (minor 2 refused) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |
| XATT9 | st_xattr.testRemoveExistingAttr | v4.2 | Standalone; both fixtures stop at EXCHANGE_ID with MINOR_VERS_MISMATCH, no case body runs | ~ remainder RC03 (minor 2 refused) | yes (inapplicable: minor 1 only, nfs.rs:54; §16.2.3) | - |

## Lead decisions (2026-12-20)

- **R-1** (krb5 and krb5p refused): RFC 8881 requires servers to *implement* RPCSEC_GSS with Kerberos V5 in all three services. It does not require every export to *accept* all three. Implement krb5 (authentication only) and krb5p (privacy) next to krb5i. Acceptance is per-export policy: by default krb5i and krb5p are accepted and krb5 gets NFS4ERR_WRONGSEC, with SECINFO and SECINFO_NO_NAME listing the accepted flavors. The decision of which flavor an export accepts goes into the isolation lane's admission kernel ([isolation design](../isolation-design.md) D1).


## 7. Fix log (lane `remainder`)

- **R-2 fixed.** A zero-result CB_COMPOUND reply with one of the RFC 8881 §19.2.5 statuses (22, 10006, 10008, 10021, 10036, 10040, 10065-10067, 10070) is a failed callback that keeps the connection and consumes no serial (`Outcome::SequenceFailed`, stage Retry). Zero results with any other status (including OK) stay BAD_XDR.
- **R-3 fixed.** Precedence text confirmed (§16.2.3 L20773 "MINOR_VERS_MISMATCH error takes precedence over all other errors"). The tag is read without the 1024 limit and the count word is read only for minor version 1; the limit is still enforced for minor 1. Reading: with an unsupported minor version the request has no known encoding, so no later field can be a decode error.
- **R-4 fixed.** The server takes the §16.2.3 two-pass method: `nfs/decode.rs` walks every operation's arguments (up to `session::MAX_OPS`, the most any session grants) and then requires the input to be exhausted, before SEQUENCE admission. A request that does not decode runs nothing, leaves the slot unused, and answers COMPOUND status NFS4ERR_BADXDR with a zero-length result array ("the server would return the error NFS4ERR_BADXDR", L20747), as the other whole-request refusals do (RC12). RFC 5531 GARBAGE_ARGS stays for the header (tag, minorversion, count), which the second pass does not cover. MINOR_VERS_MISMATCH and a bad tag still win, because they are decided before the walk. An operation refused whatever its arguments (unknown or prohibited opcode, SEQUENCE or a session operation out of place, EXCHANGE_ID after SEQUENCE) ends the walk, so its undefined arguments and anything after it are not decoded, as before. Likewise a refusal inside a reader (an attribute INVAL, an unsupported attribute) ends the walk and is reported at its position. COMPOUNDs of more than `MAX_OPS` operations are not walked: no session grants them, so TOO_MANY_OPS answers first. The walker borrows the request, allocates nothing and stores nothing; the execute pass reads each operation's arguments with the same readers. Deviation from the brief: arguments are validated, not decoded into a typed enum, because the per-operation readers interleave state checks with argument reads and unit tests drive them directly; a typed decode is a rewrite of every operation and stays open. Tests: `nfs::tests::decode::{bytes_after_the_last_operation_have_no_effect, a_malformed_later_operation_stops_every_earlier_one, every_operation_decodes_completely_or_not_at_all, an_illegal_operation_ends_decoding}`, red on the previous tree for the first three. Existing tests that sent a malformed operation after SEQUENCE and expected per-position results (`secinfo_no_name_with_an_undefined_style_is_badxdr`, `open_with_an_undefined_claim_type_is_badxdr`, `callback_update_rejects_missing_gss_and_bad_xdr`) now expect BADXDR with no results; `previous_delegation_claims_are_refused_as_no_grace` sent a stray word after CLAIM_DELEG_PREV_FH and no longer does. Linux comparison not run: nfsd decodes all operations first too but executes those before the bad one and returns BADXDR at its position; this server follows the RFC text and the lead decision (no side effect from a malformed request).
- **R-4 revised (12-20, lead decision).** The whole-COMPOUND BADXDR with zero results above failed `live_ext4_commit_args` against Linux (SEQUENCE, PUTFH, COMMIT cut mid-argument: "expected 3 results, got 0") and left the client unable to learn what happened to its slot. BADXDR is an operation status: §15.1.1.1 "The arguments for this operation do not match those specified in the XDR definition. This includes situations in which the request ends before all the arguments have been seen." §16.2.3 "If an operation is executed by the server and the status of that operation is NFS4_OK, then the next operation in the COMPOUND procedure is executed. The server continues this process until there are no more operations to be executed or until one of the operations has a status value other than NFS4_OK." So `decode::request` decodes a prefix: an operation after the first whose arguments (or opcode word) fail with BADXDR becomes `Op::Refused { code, BADXDR }` (OP_ILLEGAL as the opcode when the opcode itself is cut off) and ends decoding without interpreting its arguments; ops 0..k-1 are fully decoded and run, then the BADXDR result ends the COMPOUND. The reply is the executed reply of a SEQUENCE that was admitted, so it is cached and a retry replays it byte for byte (§2.10.6.1.3; §2.10.6.1.2 only protects the slot when SEQUENCE itself errors). SUPERSEDED (12-20, lead decision, one rule): op 0 with malformed arguments answers one result (its opcode with BADXDR, §15.1.1.1/§16.2.3), and bytes after the last operation mean that operation's arguments do not match its XDR (§15.1.1.1), so ops 0..n-2 run and op n-1 answers BADXDR unexecuted (RC13). Zero results remain only for a malformed header (tag, minorversion, count) or an unreadable opcode word, where no resop can be named. Tests: `a_malformed_first_operation_is_the_only_result`, `a_trailing_word_after_three_operations_fails_the_third`, `bytes_after_the_last_operation_fail_that_operation` (red on 025a50d). Tests: `nfs::tests::decode::{a_malformed_later_operation_follows_the_operations_before_it, a_request_cut_at_the_second_or_third_operation_answers_there, every_operation_decodes_completely_or_answers_badxdr}` (red on 82ecd10); `secinfo_no_name_with_an_undefined_style_is_badxdr`, `open_with_an_undefined_claim_type_is_badxdr` and `callback_update_rejects_missing_gss_and_bad_xdr` now expect the operation's BADXDR result. Replaces the "Linux comparison not run" note in R-4 fixed above.
- **R-5 fixed**, **R-6 fixed** (claim > 6 is BADXDR before any state gate; the CLAIM_FH + create INVAL-vs-NOTSUPP part stays a decision, recommendation INVAL).
- **R-1 implemented.** krb5 (service none) and krb5p (privacy) next to krb5i in `rpc/krb5i.rs`. Privacy: the request token must be a sealed RFC 4121 wrap token (libgssapi hides conf_state, so the Sealed flag is read from the token and any other token format is refused), the reply is wrapped with confidentiality and its overhead is reserved exactly like the MIC (the request token's overhead; a mismatch drops the reply). Acceptance is per export: `glidenfs_kernels::admission::Services` (Verus-proved `accepts`, `tests/services.rs`), default krb5i+krb5p, launcher flag `--krb5-services`. krb5 under the default gets WRONGSEC where §2.6.3.1.1 places it (puts, or the LOOKUP, LOOKUPP or OPEN by name after one) and SECINFO lists the accepted services. Tests: `rpc::krb5i::tests` (three services, every tag length 0..41 for exact reply sizing, unsealed privacy refused, context without CONF refused), `nfs::tests::remainder::{a_refused_service_gets_wrongsec_where_the_rfc_places_it, secinfo_no_name_lists_exactly_the_accepted_services}`. The libgssapi client in those tests shares no encoder with the server. Not run: a Linux client or `verify/krb5i.py` for krb5/krb5p. RC22: covered in process. Isolation-3: `Services` is part of the `Krb5i` grant and every call goes through `admission::judge` (Verus: deny iff not admitted, WRONGSEC iff admitted under a refused service, liveness for an accepted one; mutant `mut_judge_ignores_service` red in Verus and in `tests/services.rs`), so who may call and under which service is one decision.
- **R-7..R-9 do not exist** in this audit (it numbers R-1..R-6).
- Gap rows RC01, RC02, RC08, SN05, SN08, SS01, DG03 closed by tests that passed on the unfixed tree. IL03 is covered by the first-operation arm of `undefined_and_illegal_opcodes_answer_op_illegal`. CB06 and CB15 bind only the client side of the callback (the server requires/ignores them) and stay client-only gaps; CB16 needs the B2 callback fixture (recording) and stays open; KW03 is covered by the minor-version arm of the R-3 test.
