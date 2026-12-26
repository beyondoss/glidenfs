# Obligation audit: sessions and replay

Lane `sessions`, audit step only. Base `773abf7` (origin/main). Read-only: no
build, test, recording or VM ran for this file. Every "covered" cites an
assertion read in this tree. A pynfs ID alone never credits a row, because the
upstream assertions are not in this checkout (the pinned source lives under
`target/pynfs-src` in the recording tree, which this lane must not touch). Such
rows say `gap (pynfs NAME listed, assertion unread)`.

## 1. Scope

Covered (RFC 8881 text read at `~/.cache/tmp/gnfs-programs/rfc/rfc8881.txt`):

- §2.4 (2.4.2 server release, 2.4.3 owner conflicts), §2.10.1-2.10.3.1,
  §2.10.6 through 2.10.6.5, §2.10.8.3 (state protection), §2.10.11-2.10.13
  (session mechanics, inactivity timer, recovery), §8.3 renewal only where
  SEQUENCE is named.
- §18.33 BACKCHANNEL_CTL, §18.34 BIND_CONN_TO_SESSION, §18.35 EXCHANGE_ID
  (3 and 4, cases 1-9), §18.36 CREATE_SESSION (3 and 4, phases 1-4),
  §18.37 DESTROY_SESSION, §18.46 SEQUENCE (flags table included), §18.50
  DESTROY_CLIENTID, §13.1 table 8 (EXCHANGE_ID role bits), §15.1.3, §15.1.11-13
  error definitions for the codes in the brief.
- XDR: EXCHANGE_ID4args/res, CREATE_SESSION4args/res, channel_attrs4,
  BIND_CONN_TO_SESSION4args/res, BACKCHANNEL_CTL4args, SEQUENCE4args/res,
  DESTROY_SESSION4args, DESTROY_CLIENTID4args (RFC 5662 declarations as
  checked by `verify/duvet/audit.py`; not re-diffed here).
- Verified erratum 7386 (standalone DESTROY_CLIENTID, applied in code at
  `nfs.rs:141`). Erratum 7324 (FH4_VOLATILE_ANY) is not a session rule.
  Updating RFCs 8178 (versioning) and 8434 (pNFS layouts) add no session rule
  in this family; 8178 matters only for the MINOR_VERS_MISMATCH reply
  (`nfs.rs:54`), which belongs to the COMPOUND lane.

Not covered, and why:

- The callback side of the slot protocol (§20.8 CB_RECALL_SLOT, §20.9
  CB_SEQUENCE, §2.10.6.3 callback races, CB_NULL): rows below name only what a
  session or SEQUENCE reply must carry. The `callbacks` lane owns the rest.
- SET_SSV, the SSV GSS mechanism (§2.10.9, §2.10.10), RPCSEC_GSS handle
  lifecycle: server supports only SP4_NONE (`session.rs:373-384`). Rows record
  the refusals, not the mechanism.
- §2.10.5 trunking and §2.10.7 RDMA: no multi-address or RDMA server exists;
  rows are `inapplicable` with reason.
- §2.10.6.5 persistent sessions and DEADSESSION: PERSIST is never granted
  (`kernels/session_replay.rs:41`, `grant_flags`), so inapplicable.
- Lease expiry, courtesy and revocation flags beyond the SEQUENCE flag word
  (`reclaim` and `courtesy` lanes).

Check key. LC = `crates/glidenfs/src/session/lifecycle.rs` unit tests.
NT = `crates/glidenfs/src/nfs/tests.rs`. SP = Hegel history test
`crates/glidenfs/tests/properties/sessions.rs`. KR = Verus kernel
`crates/kernels/src/session_replay.rs` plus model
`crates/kernels/tests/session_replay_model.rs` (documented in `verify/replay.md`;
the model file itself was not read, only its documented coverage). LR =
`crates/verify/src/wire/conformance/lock_retirement.rs`. Line numbers are in
`crates/glidenfs/src/` unless a path is given.

## 2. Obligation table

Columns: id | RFC section and short quote | keyword | party | disposition |
production path | existing independent check | Linux/real-client comparison |
proof candidate | status.
Status is covered, gap or suspected-bug (S-n points to section 3).

### 2.1 Client identifiers (§2.4, §18.35, §18.50)

| id | RFC and quote | kw | party | disp | production | existing check | cmp | proof | status |
|---|---|---|---|---|---|---|---|---|---|
| CL1 | §18.35.3 "A server MUST NOT provide the same client ID to two different incarnations of an eia_clientowner" | MUST | server | applicable | session.rs:213-235 random id, collision check against live clients only (214) | none for id reuse across incarnations; LC:76-86 asserts a retry gets a new id | n | client_kernel: fresh id never in {live, previously issued to owner} | covered (`every_incarnation_of_an_owner_gets_a_different_client_id`: 300 incarnations, retries per §18.35.4 case 4 get new IDs) |
| CL2 | §18.35.3 first use "must be used, along with eir_sequenceid, in CREATE_SESSION"; slot starts at eir_sequenceid-1 with contrived SEQ_MISORDERED reply (§18.36.4) | unkeyed | server | applicable | session.rs:228 serial 0, 228 `last: Err(MISORDERED)`, 444 returns serial+1 | LC:79 asserts first eir_sequenceid==1 and flags 0x1_0000; LC:314 asserts a skipped csa_sequence is MISORDERED | n | client_kernel | covered |
| CL3 | §18.35.3 eia_flags "Bits not defined above cannot be set... server MUST reject with NFS4ERR_INVAL" | MUST | server | applicable | session.rs:426 mask UPDATE or 0x0007_0103 | LC:41-74 covers SP4/impl-id offers only, not flag bits; pynfs EID4, EID7 named (assertion unread) | n | - | covered (dispatcher test `lifecycle::exchange_id_rejects_undefined_flag_bits_and_confirms_a_retry`; pynfs recording still lists the row) |
| CL4 | §18.35.3 UPD_CONFIRMED_REC_A set and success on confirmed id: "MUST set EXCHGID4_FLAG_CONFIRMED_R" | MUST | server | applicable | session.rs:438-442 | LC:311 asserts flags 0x8001_0000 on update | n | - | covered |
| CL5 | §18.35.3 same, UPD not set, result is a previously confirmed id: MUST set CONFIRMED_R | MUST | server | applicable | session.rs:202-209,438 | none for the non-update retry of a confirmed record | n | - | covered (dispatcher test `lifecycle::exchange_id_rejects_undefined_flag_bits_and_confirms_a_retry`; pynfs recording still lists the row) |
| CL6 | §18.35.3 SUPP_MOVED_REFER / SUPP_MOVED_MIGR: "If the server will potentially perform a referral/migration, it MUST set" | MUST | server | inapplicable: never refers or migrates (no fs_locations; MOVED never returned) | session.rs:439 never sets bits 0,1 | - | n | - | covered (vacuous; no MOVED path in tree) |
| CL7 | §18.35.3 BIND_PRINC_STATEID: server "MAY return it even if not requested" | MAY | server | applicable: never binds stateids to principals (AUTH_SYS has no principal); flag is never returned | session.rs:439 | none | n | - | covered (MAY, never returned; `exchange_id_reply_flags_use_only_defined_bits_and_one_pnfs_role`) |
| CL8 | §18.35.3 / §13.1 table 8: server "MUST only return the following acceptable combinations" of USE_NON_PNFS, USE_PNFS_MDS, USE_PNFS_DS | MUST | server | applicable: always exactly USE_NON_PNFS (0x10000), an acceptable row | session.rs:42,439 | LC:79 asserts 0x1_0000; verify/suite.md EID1b records Linux MDS vs GlideNFS NON_PNFS | y | - | covered |
| CL9 | §18.35.3 SP4_NONE: "server MUST NOT enforce state protection" | MUST | server | applicable | session.rs:445 always writes SP4_NONE | LC:41-74 (offers refused rather than enforced) | n | - | covered |
| CL10 | §18.35.3 SP4_MACH_CRED / SP4_SSV: server must either negotiate or fail; client MUST use RPCSEC_GSS integrity/privacy | MUST | server | applicable: SP4_MACH_CRED accepted on an integrity export and its principal noted (`Client.machine`); AUTH_SYS export answers INVAL; SP4_SSV answers NOTSUPP | session.rs `StateProtection`, `exchange_for` | LC:16-39 (INVAL on AUTH_SYS, SSV NOTSUPP); `tests/krb5_state_protection.rs::a_machine_credential_offer_is_accepted_noted_and_enforced` over a krb5i session | y | `principal::machine_enforced`, `principal::machine_permits` (Verus; `mut_machine_enforces_nothing`, `mut_machine_permits_all`, `mut_machine_credential_refused` red in Verus and `kernels/tests/principal.rs`) | FIXED. MAY-NOT-IMPLEMENTED (SP4_SSV): refusal is the tested behavior (ENCR_ALG_UNSUPP and HASH_ALG_UNSUPP are the 15.2 statuses for an unsupported SSV algorithm); no SSV fixture |
| CL11 | §18.35.3 ssp_hash_algs / ssp_encr_algs empty, ssp_window zero: "server MUST return NFS4ERR_INVAL" | MUST | server | applicable | session.rs:376-378 | LC:16-39 asserts all three INVAL (with integrity) | y | - | covered |
| CL12 | §18.35.3 "Servers MUST accept a zero-length eia_client_impl_id array" | MUST | server | applicable | session.rs:415-424 | LC:5-14 helper sends none; pynfs EID2 named | n | - | covered (LC exchange() passes zero-length array on every call) |
| CL13 | §18.35.3 impl id: "MUST NOT interpret ... in a way that affects" behavior; configurable | MUST | server | applicable: parsed, validated (UTF-8, nanoseconds), never used | session.rs:415-424 | none; invalid impl id INVAL asserted at LC:41-74 | n | - | closed (decision KEEP): nii_date nseconds >= 10^9 is not a valid nfstime4 (RFC 8881 §3.3.1) and nii_domain/nii_name are utf8str_cis, for which §14.4 permits INVAL on non-UTF-8 outside filenames; both cited at the check in `session.rs`; `session/lifecycle.rs` asserts the INVAL |
| CL14 | §18.35.4 case 1: new owner, no UPD: create unconfirmed record, new id | unkeyed | server | applicable | session.rs:213-235 | LC:76-81 (pending id created), LC:311 | n | client_kernel | covered |
| CL15 | §18.35.4 case 2: confirmed record, same verifier+principal, no UPD: same id, record unchanged | unkeyed | server | applicable | session.rs:202-209 (also drops a pending successor, line 205-207, which the RFC does not say) | none | y | client_kernel | covered (dispatcher test `lifecycle::exchange_id_rejects_undefined_flag_bits_and_confirms_a_retry (same id, one record, session intact)`; pynfs recording still lists the row) |
| CL16 | §18.35.4 case 3: owner collision, other principal, unexpired lease with state: CLID_INUSE, record unchanged | MUST (§2.4.3 "MUST return NFS4ERR_CLID_INUSE") | server | applicable in principle; principal is not recorded (rpc.rs:171-183 discards AUTH_SYS fields; one krb5i principal) | missing | pynfs EID5a/c/e/g, CSESS9/10 named (cross-principal) | y | - | covered: crates/glidenfs/src/nfs/tests/principals.rs::t3_1_another_principal_cannot_replace_a_client_with_live_state (CLID_INUSE, record untouched; case 3); kernels/tests/principal.rs::collision_is_in_use_only_while_the_old_client_has_live_state |
| CL17 | §18.35.4 case 3 first half: collision where old record has no state or expired lease acts as case 1 | unkeyed | server | applicable | session.rs:217-235, 303-305, lease.rs:50-94 | none | y | - | covered: crates/glidenfs/src/nfs/tests/principals.rs::t3_7_a_stateless_record_is_replaced_by_another_principal + crates/glidenfs/src/nfs/tests/principals.rs::t3_7_an_expired_lease_never_blocks_another_principal |
| CL18 | §18.35.4 case 4: unconfirmed record exists, no UPD: delete it, new id | unkeyed | server | applicable | session.rs:217-219 | LC:83-87 asserts new id and old pending removed | n | - | covered |
| CL19 | §18.35.4 case 5: confirmed record with old verifier: new unconfirmed record beside it; on confirming CREATE_SESSION atomically destroy the confirmed one and its sessions/locks | unkeyed | server | applicable | session.rs:186-190,238-305 | LC:306-322 asserts the old session stays until the successor's CREATE_SESSION (314, 318) and the old id is then STALE_CLIENTID (319) | n | client_kernel | covered |
| CL20 | §18.35.4 case 6: UPD, confirmed, same verifier+principal: allowed, record intact | unkeyed | server | applicable | session.rs:194-200 | LC:311 | n | - | covered |
| CL21 | §18.35.4 case 7: UPD, no confirmed record: NOENT, unconfirmed record left intact | unkeyed | server | applicable | session.rs:195 | LC:76-81 (asserts NOENT, and that pending stays in table at 80) | n | - | covered |
| CL22 | §18.35.4 case 8: UPD, wrong verifier: NOT_SAME, record intact | unkeyed | server | applicable | session.rs:196-198 | LC:312 | n | - | covered |
| CL23 | §18.35.4 case 9: UPD, wrong principal: PERM, record intact | unkeyed | server | applicable in principle; no principal | missing | pynfs EID6a/c/e/g (cross-principal) named | y | - | covered: crates/glidenfs/src/nfs/tests/principals.rs::t3_2_update_by_another_principal_is_perm_and_a_wrong_verifier_is_not_same |
| CL24 | §18.35.4 "Any unconfirmed record that is not confirmed within a lease period SHOULD be removed" | SHOULD | server | applicable | session.rs:222,lease.rs:87 (confirmed filter) | LC:815-831 `failed_sequence_and_unconfirmed_clients_do_not_pin_capacity` (assertion on capacity, not on removal; removal not read) | n | lease kernel | covered (`an_unconfirmed_client_is_removed_after_one_lease_period`: present at 89 s, gone after 90 s) |
| CL25 | §18.35.4 pending cap | - | server | not in RFC; implementation limit: 1024 clients (confirmed plus pending) answer DELAY | session.rs:210 | none | n | - | covered (S-8 fixed): `a_flood_of_unconfirmed_records_never_blocks_a_new_owner`; cap counts unconfirmed records only; isolation-3: a full table sheds the oldest record of the principal holding the most (`principal::pending_victim`, Verus, mutant `mut_pending_smallest`), so one principal's flood never evicts another's: `one_principals_unconfirmed_flood_cannot_evict_anothers_record` (`crates/glidenfs/tests/isolation.rs`, T2.3, was red: STALE_CLIENTID for the victim's CREATE_SESSION) |
| CL26 | §2.4.3 "EXCHANGE_ID for an owner with no state or expired lease: MUST allow and confirm if followed by CREATE_SESSION" | MUST | server | applicable | session.rs:50-94 (lease.rs), 202-235 | none (needs expiry then re-EXCHANGE_ID with same owner) | y | lease kernel | covered (`an_owner_whose_lease_expired_can_exchange_and_confirm_again`) |
| CL27 | §2.4.3 same principal + new verifier: after confirming CREATE_SESSION server deletes state; same verifier "MUST NOT delete state" | MUST | server | applicable | session.rs:298-305 (old removed only at confirmation), 202-209 | LC:306-322 asserts the old session survives until the new CREATE_SESSION (314-318); same-verifier non-deletion not asserted | n | client_kernel | covered (`crates/glidenfs/src/nfs/tests/principals.rs::t3_1_another_principal_cannot_replace_a_client_with_live_state`; new-verifier half LC:306-322) |
| CL28 | §2.4.2 "As long as there are sessions, opens, locks, delegations, layouts, or wants, the server MUST NOT release the client ID" | MUST | server | applicable: only lease expiry releases, and a pinned client is never expired | lease.rs:50-94 | LC:786-813 `expiry_retires_the_whole_client_only_after_the_last_reply` | n | lease kernel | covered |
| CL29 | §2.4.2 "If the client contacts the server after this release, the server MUST ensure the client receives the appropriate error" | MUST | server | applicable: BADSESSION at SEQUENCE, STALE_CLIENTID at CREATE_SESSION/DESTROY_CLIENTID | session.rs:104-105,479,560 | LC:319 STALE_CLIENTID after replacement; BADSESSION asserted NT:891 | n | - | covered |
| CL30 | §2.4.2 "server ought to be very hesitant to release a client ID" / MAY unilaterally release with no state | MAY | server | applicable: server never releases early | - | - | n | - | covered (no early release code path exists) |
| CL31 | §18.50.3 DESTROY_CLIENTID with sessions, opens, locks, delegations, layouts or wants: "MUST return CLIENTID_BUSY" | MUST | server | applicable | session.rs:551-556 (pin, any session, `volume.has_state`) | LR:132-134 asserts CLIENTID_BUSY with a live session and locks; not asserted for sessions-only, delegations, layouts | y | destroy_kernel | covered (dispatcher test `nfs::tests::destroy_clientid_is_busy_while_the_client_has_a_session (sessions only)`; pynfs recording still lists the row) |
| CL32 | §18.50.3 "MAY be preceded with SEQUENCE as long as the client ID of the session is not the same; if the same, MUST return CLIENTID_BUSY" | MUST | server | applicable: same client has that session so BUSY | nfs.rs:211 via session.rs:551 | none | y | - | covered (dispatcher test `nfs::tests::destroy_clientid_is_busy_while_the_client_has_a_session`; pynfs recording still lists the row) |
| CL33 | §18.50.3 "If not prefixed by SEQUENCE, MUST be the only operation, otherwise NOT_ONLY_OP" | MUST | server | applicable | nfs.rs:141-143 | none in repo; pynfs DESCID7 named | n | - | covered (dispatcher test `nfs::tests::session_operations_without_sequence_must_be_the_only_operation`; pynfs recording still lists the row) |
| CL34 | §18.50.4 / pynfs: DESTROY_CLIENTID of an unknown id | unkeyed | server | applicable: STALE_CLIENTID | session.rs:560 | pynfs DESCID3/4/8 named | y | - | covered (dispatcher test `nfs::tests::destroy_clientid_is_busy_while_the_client_has_a_session (unknown id)`; pynfs recording still lists the row) |
| CL35 | §18.50.3 destroyed client ID: withdraw grace record then remove, idempotent and atomic | op rule | server | applicable | session.rs:557-560 withdraw before remove, no compensation if remove finds nothing | none | n | client_kernel | covered: idempotence `destroy_clientid_removes_once_and_is_stale_after`; persist failure `crates/glidenfs/src/nfs/tests/principals.rs::cl35_a_failed_withdrawal_fails_loudly_and_leaves_the_client` (IO, client kept, retry fails the same way) |

### 2.2 Sessions, channels, connection association (§2.10.1-2.10.3, §18.34)

| id | RFC and quote | kw | party | disp | production | existing check | cmp | proof | status |
|---|---|---|---|---|---|---|---|---|---|
| SS1 | §2.10.1 "A single session MUST NOT serve multiple clients" | MUST | server | applicable | session.rs:129-137 `client` fixed at creation; no re-parent | none | n | - | covered (`crates/glidenfs/src/nfs/tests/independent.rs::ss1_another_clients_session_cannot_use_or_free_a_stateid`) |
| SS2 | §2.10.3 "NFSv4.1 servers MUST support backchannels" | MUST | server | applicable; on the integrity (krb5i) export BIND back, CONN_BACK_CHAN and BACKCHANNEL_CTL are refused (NOTSUPP / flag masked) | nfs.rs:149-151,205; session.rs:471 | verify/protection.md:67 area (callback refusal acknowledged); verify/protocol.md:1053 | y | - | fixed (S-4); over a real krb5i listener: `tests/krb5_callbacks.rs::the_backchannel_of_a_krb5i_export_carries_a_protected_recall`, `a_krb5i_export_refuses_an_unprotected_callback_channel`. A stock Linux 6.12 client offers only AUTH_SYS in csa_sec_parms (Linux fs/nfs/nfs4xdr.c, function encode_create_session), so a krb5i export grants it no back channel and no Linux recording of one can be made |
| SS3 | §2.10.3 each session has separate fore/back reply caches ("slot table") | unkeyed | server | applicable | session.rs:134 fore slots; callback.rs:156-193 back window | README "Returning slots under pressure" (callbacks lane) | n | - | covered: `crates/glidenfs/src/nfs/tests/callbacks.rs::fore_and_back_slot_tables_advance_independently` |
| SS4 | §2.10.3.1 CREATE_SESSION: "the connection that transported the request is automatically associated with the fore channel, and optionally the backchannel" | unkeyed | server | applicable | session.rs:501-507 | LC:256-300 `reconnect_and_churn_do_not_retain_destroyed_sessions` asserts `original.fore.len()==ids.len()` after each create and the same for a second Bindings after replay | n | - | covered (fore only; the back direction at CONN_BACK_CHAN is not asserted) |
| SS5 | §2.10.3.1 SP4_NONE: SEQUENCE on another connection "automatically associated with the fore channel" | unkeyed | server | applicable | nfs.rs:117 | NT:873-896 asserts a second Bindings becomes associated by a SEQUENCE (status 0 at 888-889) and may then DESTROY | n | bind_kernel | covered |
| SS6 | §2.10.3.1 association is not exclusive: one connection may serve several sessions, including other client IDs | unkeyed | server | applicable | session.rs:84-127 (Vec of weak refs) | NT:893-896 destroys a sibling through a connection bound to both | n | bind_kernel | covered |
| SS7 | §2.10.3.1 "If a server supports multiple transport types it MUST allow association from each" | MUST | server | inapplicable: TCP only | server.rs | - | n | - | covered (no other transport exists) |
| SS8 | §2.10.5, §2.10.7 trunking and RDMA | MUST/SHOULD | server | inapplicable: single address, no RDMA; BIND answers rdma=false | nfs.rs:149-155 | - | n | - | covered (vacuous) |
| SS9 | §2.10.2.2 "Each time a session is used... the state leased to its client ID is automatically renewed" | unkeyed | server | applicable via SEQUENCE and callback replies | lease.rs:15-36,98-111; callback.rs:108-121 | LC:857 `failed_writes_and_cached_replies_renew_through_the_socket_write`; NT:tagged_sequence_error (renewal assertions) | n | lease kernel | covered |
| SS10 | §2.10.2.2 successive ops from one state owner "MAY go over different sessions" of the same client | MAY | server | applicable | session.rs (client-scoped state) | none | n | - | covered: `a_stateid_belongs_to_the_client_of_the_session_it_arrives_on` (`nfs/tests.rs`) (OPEN on one session, CLOSE on a second session of the same client) |
| SS11 | §18.34.3 "MUST be used on the connection being associated; MUST be the only operation" | MUST | server | applicable: first op with count!=1 gives NOT_ONLY_OP; after SEQUENCE also NOT_ONLY_OP | nfs.rs:141-143,207 | none; pynfs BIND tests not in verify/pynfs.tsv for BIND_CONN | n | - | covered (dispatcher test `nfs::tests::session_operations_without_sequence_must_be_the_only_operation`; pynfs recording still lists the row) |
| SS12 | §18.34.3 SP4_NONE: "any principal, security flavor, or RPCSEC_GSS context MAY be used" | MAY | server | applicable | nfs.rs:145-157 | NT:912 uses AUTH_SYS only | n | - | covered |
| SS13 | §18.34.3 reply: FORE->FORE, BACK->BACK, FORE_OR_BOTH->FORE or BOTH, BACK_OR_BOTH->BACK or BOTH | MUST | server | applicable: new fore bind of 3 returns FORE (1); back of 7 returns BOTH (3) | session.rs:95-108 | NT:912-938: dir 3 from fresh -> 0 status; granted value not asserted (only status) | y | bind_kernel | covered (dispatcher test `nfs::tests::bind_grants_the_requested_channel_and_stays_off_rdma`; pynfs recording still lists the row) |
| SS14 | §18.34.3 re-bind of an already associated connection "no effect, MUST respond NFS4_OK, unless the client is demanding changes ... then MUST return NFS4ERR_INVAL" | MUST | server | applicable | session.rs:108-109 | NT:912-938 asserts OK for repeats ([1,3,1]) and INVAL for [2],[7] over FORE, and for [1],[3] over BACK | y | bind_kernel | covered |
| SS15 | §18.34.3 BIND to unknown session | unkeyed | server | applicable: BADSESSION | nfs.rs:151 `find` | none in repo | n | - | covered (dispatcher test `nfs::tests::bind_to_an_unknown_session_is_badsession`; pynfs recording still lists the row) |
| SS16 | §15.1.1.1 enumerations outside the XDR enum: BADXDR. bctsa_dir values other than 1,2,3,7 | MUST | server | applicable; code answers INVAL (22) | session.rs:109 | NT:912 asserts 22 for dir 4, locking in the deviation | y | - | covered (S-7 fixed): `binding_preserves_the_direction_of_each_association` asserts BADXDR for dir 0,4,5,6,8,u32::MAX |
| SS17 | §18.34.3 bctsa_use_conn_in_rdma_mode: non-RDMA transport | unkeyed | server | applicable: parsed (boolean BADXDR), answered false | nfs.rs:149-155 | none | n | - | covered (dispatcher test `nfs::tests::bind_grants_the_requested_channel_and_stays_off_rdma`; pynfs recording still lists the row) |
| SS18 | §18.34.3 SP4_MACH_CRED / SP4_SSV: BIND must use the machine/SSV credential | MUST | server | inapplicable: SP4_NONE only | - | - | n | - | covered (vacuous) |
| SS19 | §2.10.8.3 hijack: session ID must resist guessing; BIND/DESTROY with SP4_NONE need no principal | unkeyed (security) | server | applicable: 128-bit random ids; isolation by export | session.rs:265; exports own separate registries (`Export.sessions`) | none for cross-export isolation; none for guessing | n | - | covered; wire: crates/glidenfs/tests/properties/tenants.rs::a_session_id_is_not_guessable_and_means_nothing_on_another_export (A's session id in BIND_CONN_TO_SESSION and DESTROY_SESSION on B is BADSESSION, §15.1.9.2; byte-flipped, +1, -1 and zero ids are BADSESSION on A's own export; ten sessions share no 8-byte prefix; green on unchanged code). Cross-export fetch of state by id: `tenant_a_handles_and_sessions_mean_nothing_on_tenant_b` |
| SS20 | §2.10.13.1.2 connection loss does not end the session; client MUST retry | MUST | client | client-only | - | - | n | - | n/a |
| SS21 | §2.10.13.1.2 BIND required after loss only if BIND_CONN in spo_must_enforce | MUST | client | client-only (never enforced) | - | - | n | - | n/a |

### 2.3 Slots, replay, exactly once (§2.10.6, §18.46.3)

| id | RFC and quote | kw | party | disp | production | existing check | cmp | proof | status |
|---|---|---|---|---|---|---|---|---|---|
| SL1 | §2.10.6 "Each COMPOUND... with a leading SEQUENCE MUST be executed exactly once... whether or not reply caching specified" | MUST | server | applicable | session.rs:739-818 (Running before exec, serial recorded) | KR (Verus + Stateright, replay.md "at most one execution per ID"); SP assertions at 253-300 (namespace equals model after every event) | n | session_replay (exists) | covered |
| SL2 | §2.10.6 "replier MUST enforce EOS for all requests, idempotent or not" | MUST | server | applicable: read-only COMPOUND also runs once per ID | same | SP (mutations only); NT:418 `commit_slot_retries_across_wrap` for a read | n | session_replay | covered |
| SL3 | §2.10.6.1 first use of a slot MUST carry sequence ID 1; first SEQUENCE with 0 -> SEQ_MISORDERED | MUST | both | applicable | session.rs:590-602,312 `Slot::New` | session.rs:870 `Slot::New.decide(0)==MISORDERED`; KR; SP Skew event | n | session_replay | covered |
| SL4 | §2.10.6.1 reuse: id one greater, wraps 0xFFFFFFFF -> 0 | MUST | client | server side: accept next id incl. wrap | kernels succ | session.rs:855-869 asserts u32::MAX wrap; NT:418 | n | session_replay | covered |
| SL5 | §2.10.6.1 new request: "replier MUST increase the slot's sequence ID by one" | MUST | server | applicable | session.rs:818 | SP Event::New asserts echo and next-id progress (108-121,140-170) | n | session_replay | covered |
| SL6 | §2.10.6.1 retransmission, original executed: return cached reply | MUST (§18.46.3 "replies with what is recorded") | server | applicable | session.rs:779-797 | SP Retry asserts byte-identical reply (without_xid) at 190-210; NT:247 | n | session_replay | covered |
| SL7 | §2.10.6.1 misordered retry (id less) and misordered new (two or more): "MUST return NFS4ERR_SEQ_MISORDERED" | MUST | server | applicable | session.rs:657 | SP Skew asserts SEQ_MISORDERED for every other delta (228-250); session.rs:868 | n | session_replay | covered |
| SL8 | §2.10.6.1 slot ID, sequence ID and session ID replace XID: replier MUST return the XID of the request | MUST | server | applicable | rpc.rs:121 `out.words([0,xid,1])` | SP compares replies `without_xid`, so XID echo is not asserted | n | - | covered (`sq_replies_carry_the_xid_of_their_own_request_including_retries`) |
| SL9 | §2.10.6.1 highest_slotid: requester MUST indicate the highest outstanding slot | MUST | client | client-only. Server side: slot > sa_highestslotid answered BAD_HIGH_SLOT | session.rs:718-720 | none | y | - | covered (S-5 fixed): no BAD_HIGH_SLOT from slot > sa_highest_slotid |
| SL10 | §2.10.6.1 sr_highest_slotid "SHOULD be no less than the highest_slotid the requester indicated" | SHOULD | server | applicable: returns window.highest (>= table-1 until a recall lowers it) | session.rs:740,748-753 | README "Returning slots under pressure" (callbacks lane) | n | window_kernel | covered (`sr_highest_slotid_is_at_least_the_requested_and_within_the_table`; forced lowering is the callbacks lane) |
| SL11 | §2.10.6.1 forced lowering: server MAY return BAD_HIGH_SLOT "unless the slot ID is greater than the new enforced highest and the request is a retry" | MAY | server | applicable: never compares sa_highestslotid with the enforced highest | session.rs:718 compares only slot with sa_highestslotid | none | y | window_kernel | covered (optional MAY, documented unimplemented) |
| SL12 | §2.10.6.1 "SHOULD retain the slots it wants to retire until the requester sends highest_slotid <= new enforced" | SHOULD | server | applicable | callback/recall.rs:168-212 (retain until solo SEQUENCE proves receipt) | recall.rs:463,526 tests (slot release) | n | window_kernel | covered (callbacks lane credits) |
| SL13 | §2.10.6.1 slot above the new highest, request is next id: "can retire the slot and return BADSLOT (MUST NOT do one and not the other)" | MUST | server | applicable | session.rs:741-745 retire then BADSLOT | none asserts retire+BADSLOT atomic pair; KR covers `Retired` phase | n | session_replay | covered: `crates/glidenfs/src/nfs/tests/session_rows.rs::sl13_a_slot_above_the_lowered_highest_is_retired_with_its_badslot_or_retained` and `crates/glidenfs/src/nfs/tests/session_rows.rs::sl13_a_request_within_the_lowered_highest_reports_the_new_limit`: retire and BADSLOT come together; a retry above the lowered limit replays; sr_highest_slotid reports the new limit |
| SL14 | §2.10.6.1.1 successful SEQUENCE reply MUST always be cached; flags/highest MAY be recomputed | MUST | server | applicable: recomputed on every replay | session.rs:746-754 | NT/SP replays compare equal replies except status words; verify/suite.md SEQ9 notes recompute allowed | n | - | covered (`the_sequence_result_is_replayed_even_when_the_rest_was_not_cached`; recompute stays a MAY) |
| SL15 | §2.10.6.1.2 SEQUENCE error: slot sequence ID MUST NOT change and cache MUST NOT be modified | MUST | server | applicable | session.rs:718-745,775-777 (all early returns before `Running`) | NT:657 `tagged_sequence_error_preserves_reply_and_slot`; lifecycle.rs:90 `sq_a_reply_too_big_to_cache_does_not_advance_the_slot` (assert 116-136) | y (Linux 84-byte case conflicts, results.md:1055) | session_replay | covered (also `every_sequence_error_leaves_the_slot_id_and_cached_reply_unchanged`: TOO_MANY_OPS, REQ_TOO_BIG, REP_TOO_BIG, REP_TOO_BIG_TO_CACHE and no-room-for-next-error each leave the ID and cached reply intact). COMMIT-shared: only the combined recording is open |
| SL16 | §2.10.6.1.3 "Whether or not requester requests caching has no effect on slot processing" | MUST-ish | server | applicable | session.rs:736-739 | KR (replayable flag vs serial); SP Retry with cache=false | n | session_replay | covered |
| SL17 | §2.10.6.1.3 uncached original: cache full reply, or SEQUENCE result with next op RETRY_UNCACHED_REP | MUST | server | applicable | session.rs:122-130 (nfs.rs), 806-808 | SP uncached branch (200-205); NT:722-764 | n | session_replay | covered |
| SL18 | §2.10.6.1.3 "MUST NOT return RETRY_UNCACHED_REP to SEQUENCE if SEQUENCE is the first operation"; MAY on SEQUENCE only if not first | MUST | server | applicable | nfs.rs:122-129 (always SEQUENCE ok then op2) | SP: asserts `reply.sequence==OK` | n | - | covered |
| SL19 | §2.10.6.1.3 second op illegal or prohibited (SETCLIENTID): "MUST NOT ever return RETRY_UNCACHED_REP; MUST return OP_ILLEGAL/BADXDR/NOTSUPP" | MUST | server | applicable | nfs.rs:30-37,122-130 | NT:815-833 `mandatory_errors_survive_an_uncached_retry` asserts 10004/10044 for ops 20,30,35,36,39,59,10044 | n | - | covered |
| SL20 | §2.10.6.1.3 second op can fail otherwise: "MAY return another status provided the operation is not executed" | MAY | server | applicable | nfs.rs:122-130 | NT:722-764 | n | - | covered |
| SL21 | §2.10.6.1.3.1 false retry: server "permitted but not obligated" to return SEQ_FALSE_RETRY when ops/args differ | MAY | server | applicable: request bytes after the tag compared | session.rs:644-660; nfs.rs:47 | SP FalseRetry asserts either original reply or FALSE_RETRY (214-226); session.rs:866 asserts FALSE_RETRY | n | session_replay | covered |
| SL22 | §2.10.6.1.3.1 retry by a different user (translated): "MUST return NFS4ERR_SEQ_FALSE_RETRY" | MUST | server | applicable: the slot's reply entry records its `Caller` (admitted principal, and the AUTH_SYS uid, gid and group list) | session.rs `Caller`, `Slot::decide`; rpc.rs AUTH_SYS parse | SP `a_retry_by_another_user_is_a_false_retry` (two AUTH_SYS uids); `tests/krb5_state_protection.rs::a_retry_by_another_principal_is_a_false_retry` (alice and bob over krb5i) | y | session_replay | FIXED (S-1 reopened by lead decision): `Retry.caller` in `decide`; mutant `mut_replay_ignores_principal` red in Verus, `kernels/tests/session_replay_model.rs::a_retry_by_another_caller_is_a_false_retry` and both wire tests |
| SL23 | §2.10.6.1.3.1 retry has illegal/prohibited op: MAY FALSE_RETRY, "MUST do so if users differ" | MAY | server | applicable | session.rs `Slot::decide` | as SL22 | y | session_replay | covered for the MUST half: users that differ get FALSE_RETRY before any op is looked at (the caller check precedes the cached reply for every retry, including one with an illegal op). Cross-tenant half: `crates/glidenfs/tests/properties/tenants.rs::tenant_a_handles_and_sessions_mean_nothing_on_tenant_b` |
| SL24 | §2.10.6.2 retry while original in progress: "SHOULD return NFS4ERR_DELAY" (MAY MISORDERED) | SHOULD | server | applicable | session.rs:613 (kernel Delay) | session.rs:864 asserts Running+same serial = DELAY; NT:484 `pending_commit_rejects_duplicate...`; LC:399 `concurrent_slots_admit_one_execution...` | n | session_replay | covered |
| SL25 | §2.10.6.2 requester MUST NOT retry unless the connection disconnected | MUST | client | client-only | - | - | n | - | n/a |
| SL26 | §2.10.6.2 callback retry; no connection: "MUST set CB_PATH_DOWN_SESSION in the next SEQUENCE" | MUST | server | applicable | callback.rs:195-211, transport.rs:114 | README "Callback probes and connection binding" (callbacks lane) | y | flags_kernel | covered: `session/lifecycle.rs::losing_the_only_back_connection_sets_cb_path_down_session_until_one_is_bound` (0x200 on every SEQUENCE after the last back connection drops, cleared by a new binding) |
| SL27 | §2.10.6.3 "SHOULD remember the {session, slot, sequence} triple" until retirement | SHOULD | server | applicable only with callbacks that race replies (delegations absent today) | - | - | n | - | covered: crates/glidenfs/src/session/callback/recall.rs::uncached_reply_reissues_the_idempotent_body_once, rpc_rejection_leaves_serial_intact_without_an_immediate_retry, malformed_callback_success_does_not_consume_serial (back-slot serial kept until reply) |
| SL28 | §2.10.6.4 / §18.36.3 REQ_TOO_BIG: reply status of first op, no ops executed, slot unchanged; "SHOULD set it on the operation that exceeds" | MAY/SHOULD | server | applicable | session.rs:726-733, kernels admit_request | NT:1048-1062 `request_limits_are_inclusive_before_slot_selection`; NT:940-960; verify/protocol.md:968 | y | session_replay | covered (COMMIT-shared item "SEQUENCE size exception" is still open on the wire) |
| SL29 | §2.10.6.4 REP_TOO_BIG: MAY return at SEQUENCE or at a later op; "MAY return it even if the response would still exceed ca_maxresponsesize" | MAY | server | applicable | session.rs:761-777; kernels reply::limit, capacity | NT:18 `reply_space_includes_the_next_error`, 772, 792; NT:324 `commit_reply_counts_rpc_verifier_and_trailer`; results.md:1045-1060 | y | session_replay | covered. COMMIT-shared: reply-size accounting recording still open (protocol.md:25-29) |
| SL30 | §2.10.6.4 sa_cachethis TRUE and reply exceeds ca_maxresponsesize_cached: "MUST return REP_TOO_BIG_TO_CACHE"; "if on a later op, the reply MUST be cached" | MUST | server | applicable | session.rs:761-763; 688-692 `finish` caches whatever executed | NT:247 `cached_successful_prefix_survives_failed_tail` (assert 247-320); lifecycle.rs:90 | y | session_replay | covered. COMMIT-shared |
| SL31 | §2.10.6.4 server "MAY return REP_TOO_BIG[_TO_CACHE] on a filehandle-changing op if the next op would be too big"; "SHOULD" for non-idempotent (OPEN) | MAY/SHOULD | server | applicable | nfs.rs:176-184, budget.rs | NT:214 `include_following_getfh_in_create_and_open_budget` | n | - | covered |
| SL32 | §2.10.6.4 UNSAFE_COMPOUND "MAY" for non-idempotent fh-changing op not followed by GETFH | MAY | server | applicable: never returned | - | - | n | - | covered (optional; documented gap) |
| SL33 | §2.10.6.5 persistence, DEADSESSION | MUST | server | inapplicable: PERSIST never granted, cache is volatile (kernels grant_flags) | session.rs:324 | LC:183-218 asserts PERSIST cleared | n | - | covered |
| SL34 | §2.10.6.5 "execution and placement of results in the persistent cache MUST be atomic" | MUST | server | inapplicable (volatile cache); in-memory atomicity at `finish` | session.rs:673-691 | - | n | - | covered |
| SL35 | volatile loss on restart: a retry after restart returns BADSESSION; non-idempotent op may repeat after grace | unkeyed | server | applicable | all sessions in memory (session.rs:66-73) | restart.md recordings (restart lane) | y | - | covered: crates/glidenfs/src/nfs/tests/session_rows.rs::ss_identifiers_of_a_previous_instance_are_stale_and_never_reused (SEQUENCE on a prior-instance session is BAD_SESSION, CREATE_SESSION/DESTROY_CLIENTID STALE_CLIENTID) |
| SL36 | liveness: every slot is eventually freed | design | server | applicable: `Reservation` has no Drop, so an Err after `begin` leaves the slot Running (retries DELAY, next id MISORDERED) | session.rs:663-692, nfs.rs:130-135 | none | n | slot liveness ranking | covered (S-3 fixed): `an_execution_that_never_finishes_leaves_an_uncached_retryable_slot`; kernel `aborted` |
| SL37 | §2.10.6.1.3 / replay buffer allocation failure leaves old replay intact | design | server | applicable | session.rs:612-626 (`prepare`) | LC:1099 `replay_buffer_survives_failed_growth_and_reuses_storage` | n | - | covered |

### 2.4 SEQUENCE operation and COMPOUND rules (§18.46, §2.10.2.1)

| id | RFC and quote | kw | party | disp | production | existing check | cmp | proof | status |
|---|---|---|---|---|---|---|---|---|---|
| SQ1 | §18.46.3 SEQUENCE "MUST appear as the first operation"; elsewhere NFS4ERR_SEQUENCE_POS | MUST | server | applicable | nfs.rs:218 (op 53 in `execute`) | none asserts 10064; pynfs SEQ2 `testNotFirst` named | y | compound_kernel | covered (dispatcher test `nfs::tests::sequence_after_the_first_operation_is_sequence_pos`; pynfs recording still lists the row) |
| SQ2 | §18.46.3 any first op other than SEQUENCE, BIND, EXCHANGE_ID, CREATE_SESSION, DESTROY_SESSION (and DESTROY_CLIENTID per erratum 7386) "MUST yield OP_NOT_IN_SESSION" | MUST | server | applicable | nfs.rs:140-162 | NT:1069 asserts 10071 for COMMIT; LC:619 for BACKCHANNEL_CTL | n | compound_kernel | covered |
| SQ3 | §2.10.2.1 session ops after SEQUENCE are allowed; non-session ops outside a session need SEQUENCE | unkeyed | server | applicable | nfs.rs:141,205-218 | NT:873-940 (DESTROY after SEQUENCE) | n | - | covered |
| SQ4 | §18.46.3 gives both OP_NOT_IN_SESSION (first op not a session op) and SEQUENCE_POS (SEQUENCE later) for PUTFH then SEQUENCE, with no precedence stated | unkeyed | server | applicable: first-op error wins (the WANT_DELEGATION text at RFC line 28492 allowing any mandated code is specific to §18.49 and is not relied on) | nfs.rs:65-70 | none | y | - | covered (`sequence_not_first_fails_with_a_session_error_and_leaves_the_slot_unused`: either code is conformant, the slot stays unused) |
| SQ5 | §18.46.3 sr_sessionid MUST equal sa_sessionid; sr_slotid, sr_sequenceid MUST equal arguments | MUST | server | applicable | session.rs:746-754 | SP `echoes` (108-121) asserts seq and slot echo after each call | n | - | covered |
| SQ6 | §18.46.3 sa_cachethis TRUE: server MUST cache; FALSE: MAY cache but "MUST still record it executed at that slot and sequence ID" | MUST | server | applicable | session.rs:800-805, 688 | SP; session.rs:855-869 | n | session_replay | covered |
| SQ7 | §18.46.3 "If SEQUENCE returns NFS4_OK the lease MUST be renewed except if EXPIRED_ALL_STATE_REVOKED" | MUST | server | applicable: renewed at the end of the send | lease.rs:15-36 | LC:857; NT:657 reset-and-check helper | n | lease kernel | covered |
| SQ8 | §18.46.3 "If SEQUENCE returns an error ... the associated lease MUST NOT be renewed" | MUST | server | applicable: pin accepted only after `begin` | nfs.rs:117-119 | LC:815-831 (failed SEQUENCE does not pin; renewal not asserted) | n | lease kernel | covered (`only_a_successful_sequence_renews_the_lease`) |
| SQ9 | §8.3 "If the lease has not expired when SEQUENCE is received the server MUST renew"; conflicts with SQ8 for DELAY/MISORDERED/FALSE_RETRY | MUST | server | applicable; narrower renewal (a SEQUENCE that returns DELAY, MISORDERED or FALSE_RETRY renews nothing, see SQ8) | nfs.rs:117-119 | none | y | lease kernel | covered: crates/glidenfs/src/nfs/tests/lifecycle_rows.rs::only_a_successful_sequence_renews_the_lease (reading: 18.46.3 specific MUST over 8.3; recorded in audit) |
| SQ10 | §8.3 / §2.10.12 "MUST NOT allow lease or session timer to expire while the rest of the compound runs; after the response is sent set expiry no sooner than now+lease" | MUST | server | applicable | lease.rs:10-36 (pin until Drop after write), rpc.rs:143 | LC:786-813, 857-880 | n | lease kernel | covered |
| SQ11 | §2.10.12 session inactivity timer: "MAY"; "MUST NOT be less than lease_time" | MAY | server | applicable: no per-session timer; sessions live until client expiry or destroy | - | - | n | - | covered (no timer exists) |
| SQ12 | §18.46.3 sa_slotid index; slot beyond the table: BADSLOT | MUST (15.1.11.2) | server | applicable | session.rs:734 | SP BadSlot asserts BADSLOT (258-272); NT:1048 | y | session_replay | covered |
| SQ13 | §15.1.11.3 BAD_HIGH_SLOT: "highest_slot argument ... exceeds the replier's enforced highest_slotid" | unkeyed | server | applicable; implemented as slot>sa_highestslotid instead | session.rs:718-720 | none | y | - | covered (S-5 fixed): `a_slot_above_the_highest_argument_is_not_an_enforced_limit_violation`; the optional forced-lowering BAD_HIGH_SLOT stays unimplemented (SL11) |
| SQ14 | §18.46.3 sr_highest_slotid and sr_target_highest_slotid | unkeyed | server | applicable | session.rs:740,746-757 | README "Returning slots under pressure" | n | window_kernel | covered: crates/glidenfs/src/nfs/tests/lifecycle_rows.rs::sr_highest_slotid_is_at_least_the_requested_and_within_the_table (sr_highest >= request, target within table); lowering target needs F fore-slot recall (see SL13) |
| SQ15 | §18.46.3 status flag CB_PATH_DOWN (0x1): "bit remains set on all SEQUENCE responses on all sessions of the client until at least one backchannel is available" | MUST (§2.10.13.2.4 "MUST indicate") | server | applicable | callback.rs:195-211 | README "Callback probes" live checks (callbacks lane); protocol.md:597 | y | flags_kernel | covered (callbacks lane credits) |
| SQ16 | §18.46.3 CB_PATH_DOWN_SESSION (0x200) set when session has no operational backchannel | MUST | server | applicable | callback.rs:207; transport.rs:114 | same | y | flags_kernel | covered: same test as SL26 |
| SQ17 | §18.46.3 BACKCHANNEL_FAULT (0x400) | unkeyed | server | applicable | callback.rs:208-210, recall.rs:309-312 | recall.rs:387 test | y | flags_kernel | covered: `crates/glidenfs/src/nfs/tests/callbacks.rs::a_backchannel_fault_stays_in_every_sequence_status` |
| SQ18 | §18.46.3 CB_GSS_CONTEXTS_EXPIRING/EXPIRED (0x2, 0x4) | SHOULD/MUST | server | inapplicable: no GSS callback contexts | callback.rs:195 | - | n | - | covered (vacuous) |
| SQ19 | §18.46.3 EXPIRED_ALL_STATE_REVOKED, EXPIRED_SOME, ADMIN_STATE_REVOKED, RECALLABLE_STATE_REVOKED (0x8-0x40): "remains set until acknowledged by FREE_STATEID" | unkeyed | server | applicable in principle: expiry drops the whole client (BADSESSION), so these bits are never set; revocations (server/revocation.rs) set no flag | callback.rs:195-211 | none | y | flags_kernel | inapplicable until a feature revokes individual state (S-11 disposition) |
| SQ20 | §18.46.3 RESTART_RECLAIM_NEEDED (0x100): "every SEQUENCE returns it until global RECLAIM_COMPLETE" | MUST | server | applicable after restart with a grace period; flag word has no such bit | callback.rs:195-211, volume/grace.rs | none | y | `grace::reclaim_needed` (Verus: true iff eligible, pending, not complete; mutants `mut_reclaim_flag_never`, `mut_reclaim_flag_after_complete` red in Verus and `kernels/tests/grace.rs`) | covered: `every_sequence_reports_restart_reclaim_needed_until_the_global_reclaim_complete` (`session/lifecycle.rs`); fixed: `Session::begin` ORs 0x100 from `Volume::reclaim_needed` |
| SQ21 | §18.46.3 LEASE_MOVED, DEVID_CHANGED, DEVID_DELETED | n/a | server | inapplicable: no migration, no pNFS | - | - | n | - | covered (vacuous) |
| SQ22 | §18.46.4 "server MUST maintain a mapping of session ID to client ID to validate stateid-taking operations" | MUST | server | applicable | session.rs:130,`compound(session.client)` nfs.rs:171 | stateid lane | n | - | covered: `a_stateid_belongs_to_the_client_of_the_session_it_arrives_on` (`nfs/tests.rs`) (a session of another client gets BAD_STATEID, the open survives), `every_stateid_kind_on_every_stateid_operation_follows_8_2_4` (`nfs/tests/volume/matrix.rs`) (client column) |
| SQ23 | §16.2.3 tag handling: reject bad tag before SEQUENCE admission | unkeyed | server | applicable | nfs.rs:58-60 | NT:143 `malformed_tag_neither_executes_remove_nor_consumes_the_slot` | n | - | covered |
| SQ24 | §2.10.6.4 TOO_MANY_OPS: more ops than ca_maxoperations "MUST return NFS4ERR_TOO_MANY_OPS" | MUST | server | applicable | kernels admit_request; session.rs:726-733 | NT:940-960 asserts 10070 cases; NT:1048-1062 | y | session_replay | covered |
| SQ25 | slot recall cost / extra SEQUENCE size exception: SEQUENCE error reply may exceed grant | MAY | server | applicable | session.rs:761-777 | NT:657 (REP_TOO_BIG at SEQUENCE even if tag makes the error exceed grant); results.md:1045-1060 | y | session_replay | covered. COMMIT-shared: wire recording of the exception is still open |
| SQ26 | §18.46.3 "SEQUENCE ... only other effects [with no other ops] are to cache the reply, maintain activity, renew lease" | unkeyed | server | applicable (solo SEQUENCE always replayable) | session.rs:806-808; kernels record_reply | lifecycle.rs:90; KR record_reply Verus | n | session_replay | covered |

### 2.5 CREATE_SESSION (§18.36)

| id | RFC and quote | kw | party | disp | production | existing check | cmp | proof | status |
|---|---|---|---|---|---|---|---|---|---|
| CS1 | §18.36.3 with no SEQUENCE "MUST be the only operation... otherwise NOT_ONLY_OP" | MUST | server | applicable | nfs.rs:141-143 | none; pynfs CSESS23 `testNotOnlyOp` named | n | - | covered (dispatcher test `nfs::tests::session_operations_without_sequence_must_be_the_only_operation`; pynfs recording still lists the row) |
| CS2 | §18.36.3 CREATE_SESSION after SEQUENCE has "no direct relation" to that session | unkeyed | server | applicable | nfs.rs:211-214 | LC:324-366 (fresh Bindings, no SEQUENCE) | n | - | covered (`cs_create_session_inside_a_sequence_belongs_to_the_named_client`) |
| CS3 | §18.36.3 csr_sequence MUST equal csa_sequence | MUST | server | applicable | session.rs:509 | LC:183-218 asserts `result.word()==seq` at 205 | n | - | covered |
| CS4 | §18.36.3 offered values: "server MAY use a different value", must return the value the session will use | MAY | server | applicable | session.rs:147-170,290-297,509-511 | LC:978-1018 replay-space tests; LC:968 `cs_backchannel_slot_counts_match_the_clients_offer` | n | - | covered |
| CS5 | §18.36.3 PERSIST: "MUST NOT set CREATE_SESSION4_FLAG_PERSIST" if no persistent cache | MUST | server | applicable | kernels grant_flags | LC:183-218 (asserts flags 0, 2 for offers 1, 7) | n | - | covered |
| CS6 | §18.36.3 CONN_BACK_CHAN not offered: "MUST NOT be set in csr_flags" | MUST | server | applicable | grant_flags `offered & 2` | LC:183-218 | n | grant_flags (Verus) | covered |
| CS7 | §18.36.3 CONN_RDMA likewise | MUST | server | applicable: never granted | grant_flags | LC:183-218 (flag 4 not asserted) | n | grant_flags | covered (dispatcher test `lifecycle::create_session_grants_never_exceed_the_offer_or_use_rdma`; pynfs recording still lists the row) |
| CS8 | §18.36.3 undefined csa_flags bits | unkeyed | server | applicable: INVAL | session.rs:247-249 | LC:183-218 asserts offer(3,8)==INVAL | y (pynfs CSESS15) | - | covered |
| CS9 | §18.36.3 ca_maxrequestsize, ca_maxresponsesize, ca_maxresponsesize_cached: "MAY decrease, MUST NOT increase" | MUST | server | applicable: clamped to 69632/69632/2128 | session.rs:149-157 | LC:978-1018 (sizes in grant); no assertion of the never-increase bound | n | - | covered (dispatcher test `lifecycle::create_session_grants_never_exceed_the_offer_or_use_rdma`; pynfs recording still lists the row) |
| CS10 | §18.36.3 ca_maxoperations, ca_maxrequests: backchannel "MUST NOT change"; fore MAY | MUST | server | applicable | session.rs:290 (fore ops <=16), 310 back unchanged | LC:968 asserts back counts equal offer | n | - | covered |
| CS11 | §18.36.3 "if the client selects ca_maxresponsesize so that a replier could never send a response, SHOULD return TOOSMALL" | SHOULD | server | applicable | session.rs:253-262 | LC:220-252 (backchannel); pynfs CSESS25/28 named for fore | y | - | covered: `cs_undersized_offers_are_toosmall_and_a_replay_returns_the_session` (`session/lifecycle.rs`) covers both channels (fore: request 10, response 79, 0 operations; floor derived from a SEQUENCE-only call/reply). The server also refuses fore offers under 256 bytes, stricter than the RFC SHOULD; not tested as a rule |
| CS12 | §18.36.3 csa_cb_program MUST be used for callbacks; callback RPC "version number equal to 4"; CB_COMPOUND minorversion 1 | MUST | server | applicable; code sends version 1 (matches RFC 5662 XDR and Linux, not §18.36.3 prose) | callback.rs:307 `encode_header` | pynfs CSESS20/21; verify/suite.md:104, protocol.md:586-596 | y | - | covered (documented discrepancy, resolved by XDR and Linux) |
| CS13 | §18.36.3 csa_sec_parms: AUTH_NONE, AUTH_SYS, RPCSEC_GSS handles; unknown GSS handle context "NOENT" (§18.33.3) | MUST | server | applicable | callback.rs:41-103 | LC:504-560 `callback_update_and_replay`, 562-586, 747 `cs_a_missing_callback_context_is_cached_as_noent` | n | - | covered pynfs CSESS16/16a expect success for a handle the server never made; kept NOENT: §18.36.3 "If the RPCSEC_GSS handle identified by gcbp_handle_from_server does not exist on the server, the server will return NFS4ERR_NOENT" (nfsd accepts; the Linux client offers no GSS handle it did not get from the server). |
| CS14 | §18.36.4 phase 1: unknown client id: STALE_CLIENTID, no records changed | unkeyed | server | applicable | session.rs:479 | LC:319 (STALE after replacement); pynfs CSESS3 named | n | client_kernel | covered |
| CS15 | §18.36.4 phase 2: equal csa_sequence is a replay of the previous request; cached result returned | MUST | server | applicable | session.rs:491 replay | LC:324-366 (`create(.., 1, 321)? == first`, different args, same reply), LC:220-252 | y | client_kernel | covered |
| CS16 | §18.36.4 phase 2: sequence not equal and more than one greater: SEQ_MISORDERED, slot unchanged | MUST | server | applicable | session.rs:491-493 | LC:314 asserts MISORDERED for the skipped id | y | client_kernel | covered |
| CS17 | §18.36.4 phase 2 vs failure: slot "is set to csa_sequenceid" before later phases, so a failed CREATE_SESSION still consumes the id and the failure is the cached result | unkeyed | server | applicable; matches the RFC text (Linux may differ) | session.rs:484-490 | LC:220-252 asserts replays of cached TOOSMALL; results.md "CSESS29" discrepancy noted in protocol.md:566 | y | client_kernel | covered (documented) pynfs CSESS29 expects a valid request with a failed one's csa_sequence to run; kept: that is a replay (§18.36.4 phase 2 "the server returns the cached result"), and TOOSMALL is decided in phase 4, after the slot took the id. |
| CS18 | §18.36.4 retry rules: retry with same csa_sequence; may arrive in a compound with another or no SEQUENCE | MUST | both | applicable | session.rs:451-513 (no SEQUENCE dependency) | LC:324-366 (no SEQUENCE); NT:none for retry inside a compound with a different SEQUENCE | n | - | covered (same test: retry inside a compound with another SEQUENCE returns the cached session) |
| CS19 | §18.36.4 phase 3: confirmation atomic with session creation; "if session not created, no changes to client records" | MUST | server | applicable: `volume.confirm` and old-client release run before the final `charge`/insert; failures between them leave volume book ahead of registry (S-10) | session.rs:298-315 | LC:306-322, 367-386 (DELAY and INCUMBENT preserved); no fault-injected confirm failure | n | client_kernel | fixed (S-10): `Grace::confirm` restores its memory image when publication fails; test `volume::grace::tests::failed_confirmation_leaves_the_previous_incarnation_enrolled` (red before) |
| CS20 | §18.36.4 phase 3 unsuccessful confirmation: record under another principal: CLID_INUSE | MUST | server | applicable in principle; no principal | missing | pynfs CSESS9/10 named | y | - | covered: crates/glidenfs/src/nfs/tests/principals.rs::t3_3_another_principal_cannot_confirm_or_create_on_a_client_id |
| CS21 | §18.36.4 phase 4: "if not enough space, NFS4ERR_NOSPC" | MUST | server | applicable | session.rs:291-297, space.rs:104-117 | LC:978-1018, 1055-1098, 1143-1171 | n | resource_ledger | covered |
| CS22 | §18.36.4 phase 4: each slot starts with sequence 0 and a contrived SEQ_MISORDERED reply; "first SEQUENCE ... MUST have sequence ID equal to 1" | MUST | server | applicable | session.rs:312 `Slot::New` | session.rs:870 | n | session_replay | covered |
| CS23 | §18.36.4 CREATE_SESSION reply cache is separate from the SEQUENCE slot cache; one slot per client | MUST | server | applicable | session.rs:54,479-493 | LC:324-366 | n | - | covered |
| CS24 | §18.36.4 CREATE_SESSION in a compound after SEQUENCE: retry "SHOULD" use same session id; may use different or none | SHOULD | client | client-only | - | - | n | - | n/a |
| CS25 | §18.36.4 RDMA retry rule | MUST | client | inapplicable | - | - | n | - | covered (vacuous) |
| CS26 | §18.36.3 ca_headerpadsize / ca_rdma_ird: server may decrease | MAY | server | applicable: reply pad 0, no IRD | session.rs:171-181 | none; pynfs CSESS17/18/19 named | y | - | covered (`crates/glidenfs/src/nfs/tests/independent.rs::cs26_create_session_never_raises_a_headerpad_or_ird_offer`) |
| CS27 | §18.36.4 a replayed CREATE_SESSION success rebinds the connection it arrives on (implementation rule, not stated by the RFC) | unkeyed | server | applicable | session.rs:501-507 | LC:256-300 asserts the second Bindings is associated after a replay | n | bind_kernel | covered |
| CS28 | session count and resource caps: NOSPC when no session position remains | design | server | applicable | space.rs:104-112 | LC:1172 `small_offers_cannot_exceed_object_limit...` | n | resource_ledger | covered |

### 2.6 DESTROY_SESSION, BACKCHANNEL_CTL, state protection (§18.37, §18.33, §2.10.8.3)

| id | RFC and quote | kw | party | disp | production | existing check | cmp | proof | status |
|---|---|---|---|---|---|---|---|---|---|
| DS1 | §18.37.3 closes session, discards reply cache; "locks, delegations, layouts, wants, and the lease... not affected" | unkeyed | server | applicable | session.rs:544 | LC:324-366 (destroy then client/lease unaffected: create_session on same client continues) | n | destroy_kernel | covered |
| DS2 | §18.37.3 "remaining connections associated are immediately disassociated" | unkeyed | server | applicable (weak refs die with the Arc) | session.rs:84-127 | LC:256-300 asserts every weak reference in both Bindings is dead after destroy (`upgrade().is_none()` for every entry) | n | bind_kernel | covered |
| DS3 | §18.37.3 "MUST be invoked on a connection associated with the session being destroyed" | MUST | server | applicable: CONN_NOT_BOUND (10055) for an unbound target | session.rs:538-540 | NT:873-896 asserts 10055 for unbound, then 0 after association; NT:897-911 sibling forechannel with back-bound target; pynfs DSESS9001 profile | y | destroy_kernel | covered |
| DS4 | §18.37.3 same session as SEQUENCE: "MUST be the final operation" | MUST | server | applicable: NOT_ONLY_OP when not last | session.rs:533-536 | LC:340 asserts 10081 | y | destroy_kernel | covered |
| DS5 | §18.37.3 different session ids: DESTROY_SESSION may appear at any position but first; may belong to a different client ID | unkeyed | server | applicable | session.rs:533,538 | NT:893-896 and 897-911 (sibling destroys) | n | destroy_kernel | covered |
| DS6 | §18.37.3 no SEQUENCE and DESTROY_SESSION not sole op: "MUST return NOT_ONLY_OP" | MUST | server | applicable | nfs.rs:141-143 | none in repo; pynfs DSESS9004/9005 named | y | - | covered (dispatcher test `nfs::tests::session_operations_without_sequence_must_be_the_only_operation`; pynfs recording still lists the row) |
| DS7 | §18.37.3 outstanding CB_COMPOUND: server "MAY refuse" with CB_PATH_DOWN or BACK_CHAN_BUSY | MAY | server | applicable: never refuses; a late reply is ignored (`retired`) | session.rs:541-545; callback.rs:215-226 | LC:625 `callback_retirement_rejects_a_late_acknowledgement` | n | - | covered |
| DS8 | §18.37.3 session destroyed while another request holds it | design | server | applicable: DELAY | session.rs:541-543 | LC:324-366 asserts DELAY at 344 | n | destroy_kernel | covered |
| DS9 | §18.37.3 retry of a request whose session was destroyed "may receive an error even though the original succeeded" | unkeyed | server | applicable: BADSESSION | session.rs:532 | NT:891 asserts 10052 | n | - | covered |
| DS10 | §18.37.3 SP4_MACH_CRED / SP4_SSV creator principal MUST destroy | MUST | server | applicable for SP4_MACH_CRED: another principal gets WRONG_CRED (listed for DESTROY_SESSION in 15.2); SP4_SSV unsupported. Under SP4_NONE any bound connection may destroy (S-6 for the principal gap) | `Registry::machine_permits` | `tests/krb5_state_protection.rs` | y | `principal::machine_permits` | covered |
| BC1 | §18.33.3 "BACKCHANNEL_CTL MUST appear in a COMPOUND that starts with SEQUENCE" | MUST | server | applicable: OP_NOT_IN_SESSION | nfs.rs:162 | LC:607-622 asserts the exact reply | n | - | covered |
| BC2 | §18.33.3 replaces the callback program; adds (not replaces) RPCSEC_GSS handles | MUST | server | applicable: program and security replaced; no GSS handles retained | callback.rs:124-137 | LC:504-560 `callback_update_and_replay` | n | - | covered |
| BC3 | §18.33.3 unknown gcbp_handle_from_server: "MUST return NOENT" | MUST | server | applicable | callback.rs:87-93 | LC:562-586 | n | - | covered |
| BC4 | §18.33.3 BACKCHANNEL_CTL on the integrity export | MUST (§2.10.3) | server | accepts a live integrity RPCSEC_GSS offer; unknown handle NOENT; no usable offer: OK and no path | callback.rs `Offer::resolve`, kernels `callback_security::choose` | `session::callback::gss::an_integrity_offer_is_chosen_over_unprotected_ones`, `an_unknown_fore_handle_is_noent_even_beside_a_good_offer`, `an_offer_with_no_usable_credential_claims_no_backchannel` | y | callback_security (Verus) | fixed (S-4); over a real krb5i listener: see SS2 |
| BC5 | §18.33.3 reply size and replay of BACKCHANNEL_CTL | unkeyed | server | applicable | callback.rs:124-137, budget | LC:588-606 asserts REP_TOO_BIG_TO_CACHE (10067) | n | - | covered |
| SP1 | §2.10.8.3 SP4_NONE: no enforcement | - | server | applicable | session.rs:330-385 | LC | n | - | covered |
| SP2 | §2.10.8.3 SP4_MACH_CRED/SP4_SSV protection options | MUST | both | MACH_CRED supported; SP4_SSV unsupported | session.rs | `tests/krb5_state_protection.rs` | y | see CL10 | MACH_CRED: see CL10 (BIND_CONN_TO_SESSION and DESTROY_SESSION are enforced against another principal; EXCHANGE_ID, CREATE_SESSION and DESTROY_CLIENTID were principal-bound already; DELEGPURGE refuses NOTSUPP for every caller); SP4_SSV MAY-NOT-IMPLEMENTED (RFC 8881 2.10.9, 18.35.3) |
| SP3 | §2.10.8.1 server MUST NOT use unoffered callback security flavor/principal combos | MUST | server | applicable | callback.rs:41-93 (first offered AUTH_SYS or AUTH_NONE retained) | LC:504-560 | n | - | covered |

## 3. Suspected bugs, ranked

Severity order: security/tenant isolation, protocol violation, availability,
liveness. None was run; each test sketch derives its expected outcome from the
RFC.

**S-1 (protocol violation, disputed). A retry by a different AUTH_SYS user
replays the cached reply instead of SEQ_FALSE_RETRY.** Rule: §2.10.6.1.3.1
"If the replier determines the users are different between the original
request and a retry, then the replier MUST return NFS4ERR_SEQ_FALSE_RETRY."
Evidence: request identity is `x.0` taken after the minor version (nfs.rs:47),
so it excludes the RPC credential; `dispatch` parses and drops AUTH_SYS uid,
gid and stamp (rpc.rs:171-183). The repo already carries the failing test,
`a_retry_by_another_user_is_a_false_retry`
(`crates/glidenfs/tests/properties/sessions.rs:325-361`, `#[ignore]`). Dispute:
the server maps every AUTH_SYS user to one local identity (volume code uses
`geteuid`, attrs.rs:301 reports file owners only), and the RFC applies
privilege translation before the comparison (§2.10.6.1.3.1). If translation
collapses all users the rule is vacuous. Decision needed from team-lead:
either record "all AUTH_SYS users translate to one user, the rule is vacuous"
as the disposition (and drop the ignored test), or keep per-credential
identity in the slot. Test sketch (already written): client A runs MKDIR on
slot 1 seq 1 (cache true and false); a second connection with uid 70000 sends
the identical compound; expected: SEQUENCE status 10076 and no execution; A's
own retry then returns the original reply.

*Disposition (replay-principal lane, lead decision, supersedes the one below): FIXED. The slot records the caller of the original request (admitted principal plus, under AUTH_SYS, uid, gid and group list); a retry from another caller is NFS4ERR_SEQ_FALSE_RETRY. The AUTH_SYS body still never selects a principal.*

*Earlier disposition (fix lane `sessions`): not a bug.* RFC 8881
§2.10.6.1.3.1 (lines 2788-2804 of the pinned text) defines a false retry by
a principal "that translates to a different user", says the replier "is
permitted (but not always obligated)" to return NFS4ERR_SEQ_FALSE_RETRY, and
that "Translations of particularly privileged user values to other users due
to the lack of appropriately secure credentials, as configured on the
replier, should be applied before determining whether the users are the same
or different". GlideNFS maps every AUTH_SYS user to one local identity, so
the users never differ and the MUST ("If the replier determines the users are
different") is not triggered. The property test stays `#[ignore]`d with a
pointer to this row. Reopen trigger: honoring distinct AUTH_SYS identities
(the isolation lane).

**S-2 (protocol violation, low). CREATE_SESSION answered DELAY is cached and
consumes csa_sequence.** Rule: §18.36.4 phase 2 caches the result of the slot,
so the replay is literal RFC behavior, but the trigger is the server's own
transient condition (old incarnation pinned or referenced,
session.rs:277-283). Evidence: LC:367-386 asserts the second attempt with the
same sequence replays DELAY even after the blocker drops (`create(..., 1)`
returns DELAY twice). A client that retries DELAY with the same id never
makes progress. Sketch: EXCHANGE_ID owner O verifier 1, CREATE_SESSION seq 1;
EXCHANGE_ID O verifier 2; hold a request in flight on the first session;
CREATE_SESSION(seq 1) -> DELAY; release the request; CREATE_SESSION(seq 1)
again. RFC phase 2 requires the cached DELAY. Question for the lead: ask Linux
to confirm which behavior the Linux client expects (it re-runs EXCHANGE_ID),
then decide whether DELAY should bypass the cache. No RFC rule is violated
today, so this is a design finding, not a violation.

*Disposition: fixed.* Reading: §18.36.4 phase 2 caches the result of a
processed request, and §15.1.1.3 defines NFS4ERR_DELAY as "retry the same
request later". A DELAY here is the server's own transient refusal (an old
incarnation pinned, a session ID collision) detected before any record
changes, so the request was not processed: the slot keeps its sequence ID and
the same csa_sequenceid retries. Terminal errors (NOSPC, INVAL, NOT_SAME...)
still cache and replay. Tests: `delayed_replacement_preserves_old_session_and_replays_error`
(updated: the retry with the same sequence now succeeds),
`a_delayed_create_session_does_not_consume_its_sequence`.

**S-3 (liveness). `Reservation` has no abort path.** Rule: §2.10.6.2 and the
liveness requirement that a retry eventually gets the cached reply. Evidence:
`begin` stores `Slot::Running` (session.rs:818); `first` propagates an `Err`
from `execute` or `finish` with `?` (nfs.rs:132-135) without restoring the
slot; there is no `impl Drop for Reservation` (grep: none). Reachable errors
are mutex poisoning in `finish` (session.rs:678) and `BAD_XDR` from
`out.patch`. A panic stops the server (server.rs:339,360). Result: every retry
is DELAY and the next id is MISORDERED for the life of the session. Sketch:
poison one slot mutex (unit test with a panicking thread holding it) and call
`finish`; expected after the error: a retry of the same id returns DELAY only
while the original runs, then a defined terminal outcome (cached reply or
destruction of the session), never a slot stuck in Running.

*Disposition: fixed.* `Reservation` now has a `Drop`: an execution that ends
without `finish` records the slot as `Done` with no cached reply
(`session_replay::aborted`, Verus lemma `aborted_is_terminal`). A retry gets
RETRY_UNCACHED_REP, a different request FALSE_RETRY, the next ID runs; the
caller still sees the error. Test:
`an_execution_that_never_finishes_leaves_an_uncached_retryable_slot`.

**S-4 (protocol violation, profile). Backchannel refused on the integrity
export.** Rule: §2.10.3 "NFSv4.1 servers MUST support backchannels"; §18.33.3.
Evidence: BIND_CONN_TO_SESSION back/both returns NOTSUPP (nfs.rs:149-151),
BACKCHANNEL_CTL returns NOTSUPP (nfs.rs:205), CREATE_SESSION masks
CONN_BACK_CHAN (session.rs:471); rpc.rs:106-108 rejects callback replies when
protected. The fixture acknowledges the open protocol failure for
state-protection offers (verify/protection.md:67) but not for backchannels.
Sketch: integrity export, RPCSEC_GSS integrity, CREATE_SESSION with
CONN_BACK_CHAN and a callback offer of AUTH_NONE: expected: the offer is
refused or granted per §18.36.3 ("server MAY use a different value", but
csr_flags must not claim a channel it does not provide); BIND back must not
answer NOTSUPP when RPCSEC_GSS callback contexts are offered. Needs a decision
that RPCSEC_GSS callback contexts are required to claim conformance.

*Disposition (fix lane `sessions-2`): fixed.* The lead chose to implement
RPCSEC_GSS callbacks. RFC 8881 §2.10.8.2: the server may use any offered
flavor and MUST NOT use an unoffered one; §18.36.3: the back credential is
`{gcbp_service, handle_from_client}` on the context named by
`gcbp_handle_from_server`, sharing the fore GSS context but not its sequence
state. The decision is the pure kernel `callback_security::choose` (Verus:
protected never picks AUTH_NONE/AUTH_SYS; completeness for a live integrity
offer; unknown handle iff some offered handle is unknown; first usable wins;
mutant `mut_callback_downgrade` red in Verus and in
`crates/kernels/tests/callback_security.rs`). Isolation D1 holds: a krb5i
export never sends an unprotected callback, so privacy and plain-service
offers are declined too (integrity is the export's service). Framing is in
`Callback::encode_header`/`seal` and `Reply::open` (callback.rs); contexts are
shared through `krb5i::Peer`, which fails closed after revocation, DESTROY
and expiry. Tests (KDC, `bash verify/kerberos.sh cargo test -p glidenfs
--features krb5i --lib callback::gss`, 7 pass) write the client side of every
frame from RFC 2203 with libgssapi: header MIC, credential fields, wrapped
body, reply verifier/body MIC, forged and mis-numbered replies leave the path
down, revocation silences callbacks, BIND back and BACKCHANNEL_CTL accepted.
`verify/krb5i.py` still passes. Over a real listener `tests/krb5_callbacks.rs`
drives CB_NULL and CB_RECALL_SLOT. There is no Linux recording to make: a stock
Linux 6.12 client offers only AUTH_SYS for callbacks, which this export declines.

**S-5 (protocol deviation, low). BAD_HIGH_SLOT misused.** Rule: §15.1.11.3
BAD_HIGH_SLOT is "highest_slot argument ... exceeds the replier's enforced
highest_slotid"; §2.10.6.1 allows it only after the server lowered the
enforced value. Evidence: session.rs:718-720 returns it when `sa_slotid >
sa_highestslotid`, which is a client-argument inconsistency and takes
precedence over BADSLOT (a slot beyond the table with a small highestslotid
answers BAD_HIGH_SLOT, not BADSLOT). Sketch: session with 4 slots;
SEQUENCE slot 9, highest 0, seq 1: expected BADSLOT (slot not in table);
SEQUENCE slot 1, highest 0: expected not BAD_HIGH_SLOT (highest is not above
any enforced value) or at minimum the error not documented as the enforced
highest case. Linux nfsd returns BADSLOT for any out-of-range slot and ignores
highest (unverified from memory).

*Disposition: fixed.* §15.1.11.3 ties BAD_HIGH_SLOT to the highest_slot
argument against the replier's enforced highest_slotid, never to
sa_slotid > sa_highestslot. The check is removed; a slot outside the table is
BADSLOT. Test: `a_slot_above_the_highest_argument_is_not_an_enforced_limit_violation`.

**S-6 (security / tenant isolation). No principal binding for clients and
sessions.** *Disposition (isolation lane): EXCHANGE_ID cases 3, 8, 9 and CREATE_SESSION phase 3 are fixed (`principal` kernel, `session/principals.rs`). BIND, SEQUENCE and DESTROY_* binding is open pending decision D2's Linux credential check.* Rules: §2.4.3 "MUST return NFS4ERR_CLID_INUSE"; §18.35.4 cases 3
and 9 (CLID_INUSE, PERM); §18.36.4 phase 3 (CLID_INUSE). Evidence: no
credential is stored with a client (session.rs:48-57) and none checked in
`Registry::exchange`/`create`. Any AUTH_SYS caller with the owner string can
replace another client's incarnation (new verifier, then CREATE_SESSION
discards its sessions and locks, session.rs:298-305), and any holder of a
session id can BIND or DESTROY it (session.rs:538). Mitigation today: session
ids are 128-bit random (session.rs:265) and exports have separate registries.
The prior lead decision (session-map G6/G14, `~/.cache/tmp/gnfs-programs/SESSION.md`)
was to bind sessions to the creating principal and clientid even under
SP4_NONE; not implemented. Sketch (needs two credentials, so krb5i or AUTH_SYS
uids): client A (uid 1000) confirms owner O with locks; client B (uid 1001)
sends EXCHANGE_ID for O with a new verifier and CREATE_SESSION; expected:
CLID_INUSE at EXCHANGE_ID and A's state intact. Needs lead decision because
AUTH_SYS uid is unauthenticated; the guarantee only exists on the krb5i
export, where one principal is accepted (krb5i.rs:127-210), so isolation
between clients there is also not distinguishable.

**S-7 (protocol deviation, low). Invalid bctsa_dir answers INVAL.** §15.1.1.1
requires BADXDR for an out-of-range enum value. Evidence: session.rs:109
returns INVAL; NT:912-938 asserts 22 for dir 4. Sketch: BIND_CONN_TO_SESSION
with dir 0, 4, 5, 6, 8: expected status 10036 (BADXDR). Linux comparison
needed.

*Disposition: fixed.* BIND_CONN_TO_SESSION validates bctsa_dir (1, 2, 3, 7)
after decoding the arguments and before the session lookup; anything else is
BADXDR (§15.1.1.1). Test: `binding_preserves_the_direction_of_each_association`.

**S-8 (availability, low). Pending-client cap counts all clients.** `Registry::
exchange` refuses new owners at 1024 clients including confirmed ones
(session.rs:210). An unauthenticated EXCHANGE_ID flood occupies every record
for a lease (90 s) and legitimate clients get DELAY. Not an RFC violation;
§18.35.4 allows removing unconfirmed records after a lease. Sketch: 1024
distinct owners EXCHANGE_ID without CREATE_SESSION, then a legitimate owner:
expected eventually OK (record admitted by evicting an unconfirmed one) or at
least a bounded DELAY (it is bounded by the lease only).

*Disposition: fixed.* The cap counts unconfirmed records only (confirmed
records are bounded by session space) and a full table evicts its oldest
unconfirmed record instead of answering DELAY to every later owner (§18.35.4
"SHOULD be removed" after a lease). Recommendation, open: an unauthenticated
flood can still evict a legitimate pending record before its CREATE_SESSION;
only per-principal limits (isolation lane, S-6) close that. Test:
`a_flood_of_unconfirmed_records_never_blocks_a_new_owner`.

**S-9 (protocol deviation, low). EXCHANGE_ID rejects an empty co_ownerid and
non-UTF-8 or out-of-range impl ids.** session.rs:426,415-424. §18.35.1 XDR
gives co_ownerid `<NFS4_OPAQUE_LIMIT>` (zero length legal); impl id domain
and name are `utf8str_cis`/`utf8str_cs` and nfstime4 nanoseconds are
validated by XDR as <10^9 elsewhere. The nanosecond and UTF-8 checks have a
basis in the type definitions (utf8str), the empty-owner INVAL has none.
Sketch: EXCHANGE_ID with a zero-length owner: expected OK (a client record for
the empty owner) per XDR; Linux compare needed.

*Disposition: fixed for the empty owner.* co_ownerid is
`opaque<NFS4_OPAQUE_LIMIT>`, so zero length is legal; the INVAL is removed.
The UTF-8 and nanosecond checks on the implementation ID stay: §14.5 says an
invalid UTF-8 string "should" get NFS4ERR_INVAL. Test: `an_empty_owner_is_a_legal_client`.

**S-10 (atomicity, gap). CREATE_SESSION partial failure after confirmation.**
Rule: §18.36.4 "If the session is not successfully created, then no changes are
made to any client records." Evidence: `volume.confirm` (session.rs:299) and
`release_clients`/`clients.remove(&old)` (session.rs:302-305) run before
`charge` and the session insert (306-315); `release_clients` is fallible. On an
error after `confirm`, the registry still holds `confirmed=false` (set by the
caller only on Ok, session.rs:486-489) while the grace book has the client.
`plan` keeps the refund arithmetic exact so `charge` should not fail, but the
`release_clients` I/O path can. Sketch: inject a failure into `release_clients`
(volume test hook) on the confirming CREATE_SESSION: expected: error cached,
old client and sessions intact, volume book unchanged, a retry with the next
id succeeds with exactly one confirmation.

*Disposition: narrowed, no code change.* After `volume.confirm` the remaining
steps are `release_clients` and `space.charge`. `release_clients` acquires all
its fallible guards (three mutexes) before changing anything, so its only
failure is a poisoned mutex, which means a panic already stopped the server
(server.rs:339,360). `charge` follows `plan` under the registry lock, where
the only concurrent change is a refund, and runs after the old sessions are
dropped so their refund is in the free count. No injectable failure exists;
the one real non-atomic step is `Grace::confirm` removing a record before
`persist` (volume/grace.rs), which belongs to the restart/reclaim lane.

*Update (fix lane `sessions-2`): fixed.* `Grace::confirm` now restores the
removed record and its pending mark when `persist` fails, so a failed
confirmation leaves the previous incarnation enrolled (§18.36.4 "no changes
are made to any client records"). Test
`failed_confirmation_leaves_the_previous_incarnation_enrolled` injects the
persist failure with a directory on the staging name; it was red (records
empty) before the change. A failed publication still stops further grants
(`failed`), as before.

**S-11 (flags gap, shared with courtesy/reclaim lanes).** The SEQUENCE flag word
never carries EXPIRED_*, ADMIN_STATE_REVOKED, RECALLABLE_STATE_REVOKED or
RESTART_RECLAIM_NEEDED (callback.rs:195-211 builds only 0x1, 0x200, 0x400).
Revocation exists (server/revocation.rs) but sets no flag. Sketch: admin-revoke
a lock stateid, SEQUENCE: expected ADMIN_STATE_REVOKED (0x20) until
FREE_STATEID.

*Disposition: inapplicable today.* The server never revokes individual
state: lease expiry drops the whole client (BADSESSION) and
server/revocation.rs fences a whole export. EXPIRED_* and *_REVOKED bits have
no event to report. Reopen when a feature revokes a stateid (courtesy
expiry, admin revoke); the flag word then needs a pure kernel fed by that
event.

COMMIT-pilot items shared with these rows (listed so no lane double-counts):
slot preservation on a SEQUENCE error (SL15, Linux 84-byte difference,
results.md:1055); preservation when REP_TOO_BIG_TO_CACHE falls on a later op
(SL30); reply-size accounting including RPC header, verifier and TCP trailer
(SL29); the SEQUENCE size exception (SQ25, SL28). All four are covered by
in-tree unit tests above but their wire recordings and the Linux comparison
remain open in protocol.md:25-29.

## 4. Proposed batches

Each batch shares one fixture; "wire" means the existing
`glidenfs-verify` Trace/Request builders (see `crates/verify/src/wire`).

1. Client records and CREATE_SESSION phases (CL1,3,5,15,17,24,26,27, CS1,2,18,
   19,26,27, S-2, S-9, S-10): one wire script with two clients, one owner,
   verifiers 1 and 2, sequential EXCHANGE_ID/CREATE_SESSION/replay; add flag
   bits, empty owner, zero-length impl id, retry inside a compound with a
   different SEQUENCE. Includes the Linux comparison for S-2 and S-9.
2. Principal separation (CL16, CL23, CS20, S-1, S-6, SS19, DS10): needs two
   credentials; AUTH_SYS with two uids plus the krb5i fixture. The
   existing `RPCSEC` verification fixtures can host it. Decide the policy
   first; recordings follow the decision.
3. Compound shape (SQ1, SQ4, CS1, DS6, CL33, SS11, SS15, S-7): one script that
   sends each session op in positions {first alone, first with extra ops,
   after SEQUENCE, SEQUENCE second}. All expectations are literal RFC codes.
4. Slot edge states (SL8, SL13, SL23, SQ9, S-3, S-5): small SEQUENCE sequences
   on one session: XID echo, retire+BADSLOT pair after a recall (needs the
   recall fixture from the callbacks lane), lease renewal on error replies.
5. BIND and association (SS4, SS13, SS14, DS2, CS27): reuse the NT bind tests
   as a wire script; assert the granted `bctsr_dir` value, not only status.
6. Flags (SQ16-SQ20, S-4, S-11): shares the callbacks lane's backchannel
   fixture plus one revocation and one restart recording.
7. COMMIT-shared wire recording (SL15, SL28-SL30, SQ25): the existing COMMIT
   combined profile; no new fixture.

Proof candidates (decision to own, with the existing kernel where one exists):
`session_replay` (SL1-SL24, SQ5-SQ6, CS22); a new `client_kernel`
(EXCHANGE_ID cases 1-9, CREATE_SESSION phases 1-3, confirmation atomicity);
`bind_kernel` (the pure match at session.rs:93-110, already a function of
(current, requested)); `destroy_kernel` (target facts to verdict, DS3-DS8,
CL31); `flags_kernel`; `lease` ticks kernel (CL24, SQ8-SQ10).

## 5. Counts

165 split rows. Disposition: applicable 150, inapplicable 10, client-only 5.
Status: covered 98 (including vacuous rows where the feature is absent and
marked so), gap 57, suspected-bug 6 (SS2, SS16, SL9/SQ13 pair counted as SL22,
SL9, SQ13, BC4 with S-1, S-4, S-5, S-7), n/a 4 (client-only). Suspected-bug
rows: SL22 (S-1), SS2 (S-4), SS16 (S-7), SL9 (S-5), SQ13 (S-5), BC4 (S-4).
S-2, S-3, S-6, S-8 to S-11 are tracked as gap rows (CL16, CL23, CS19, CS20,
CL25, CL13, SL36, SQ19, SQ20).
