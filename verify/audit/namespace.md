# Audit: filehandles, namespace and attributes

Lane `namespace`, base `cd2573d` (main after the locking-isolation, state and
sessions audits). Read-only audit: no build, no recording, `audit.py` not run
(it fetches sources and installs Duvet with cargo). Rows come from the RFC text
in `~/.cache/tmp/gnfs-programs/rfc/rfc8881.txt` and from reading the code at
the paths cited. Nothing was executed, so "covered" means a test or recorded
wire check that asserts the behavior exists in the tree; it does not mean the
run was re-observed green here (see `verify/results.md` for recorded runs).

## 1. Scope

RFC 8881 §4 (filehandles, root and public, persistent and volatile,
`fh_expire_type`, BADHANDLE/FHEXPIRED/STALE/NOFILEHANDLE), §16.2.3.1.1-2
(current and saved filehandle, current stateid) as they apply to these
operations, §18.1 ACCESS, §18.4 CREATE, §18.7 GETATTR, §18.8 GETFH, §18.9 LINK,
§18.13 LOOKUP, §18.14 LOOKUPP, §18.15 NVERIFY, §18.19 PUTFH, §18.20 PUTPUBFH,
§18.21 PUTROOTFH, §18.23 READDIR, §18.24 READLINK, §18.25 REMOVE, §18.26
RENAME, §18.27 RESTOREFH, §18.28 SAVEFH, §18.30 SETATTR (everything except
`size`, which is io-recovery), §18.31 VERIFY, §5 (attribute classes, §5.5
direction, §5.6/5.7 tables, §5.8 definitions that GlideNFS reports), §6.2.4
mode, §14 (name and UTF-8 errors) and §15 (§15.1.2, §15.1.7, §15.2 per-operation
error lists). XDR: `nfs_fh4`, `component4`, `bitmap4`, `fattr4`, `change_info4`,
`createtype4`, `entry4`/`dirlist4`, `access4` masks. The four definitions that
keyword extraction missed for this lane (LOOKUP, PUTROOTFH, SAVEFH, RESTOREFH)
are rows NL-01..NL-03, NF-01, NF-20..NF-23 (SAVEFH) and NF-24..NF-27 (RESTOREFH).

Existing namespace evidence is reused, not redone: `verify/protocol.md`
sections "Hard links", "Renaming directories", "Exclusive creation" (only the
name/attribute parts), "Setting timestamps", "Attribute direction and bitmap
length", "Conditional updates within a compound", "Masked mode errors",
"Namespace and security discovery", "UTF-8 tags and component names",
"Directory continuation", "CREATE and special inodes", plus `verify/suite.md`
(pynfs cases LKPP*, PUTFH*, RNM*, SEC*, COMP3), `verify/pynfs.tsv`, and the
Rust tests named below. The pinned pynfs set has **no** LOOKUP, GETATTR,
READDIR, READLINK, REMOVE, CREATE, LINK, ACCESS, SAVEFH or RESTOREFH case
(`verify/pynfs.tsv`: only LKPP, PUTFH, RNM, SEC, SECNN, COMP).

Cross-lane canonical rows (not re-split here): TI-05 (BADHANDLE/STALE),
TI-07 / SB-T7 (FHEXPIRED), TI-08 (WRONGSEC), TI-09/TI-10
(SECINFO) in `locking-isolation.md`; ST-S15..ST-S19 (current stateid
substitution and clearing) in `state.md`; SQ rows (COMPOUND position, replay)
in `sessions.md`. OPEN (including create and exclusive create), OPENATTR/named
attributes, ACL/dacl (§6.2.1-6.2.3), SECINFO beyond what is cited, and
SETATTR `size` are other lanes.

Not covered: the RFC Editor errata list (the cached `errata.json` lives only in
the other job's `target/`; I did not read it). Errata applied from
`verify/protocol.md`: 7324 (`FH4_VOLATILE_ANY`, row NF-13) and 2299 on RFC 5661
(LOOKUPP/SECINFO_NO_NAME PARENT, row NL-22). RFC 8178 (versioning) and
RFC 8434 (layouts) do not touch these operations.

Existing checks cited (short names):

- `NS` = `crates/verify/src/wire/conformance/namespace.rs` (paired guest wire test, `namespace()` at :278-380, `namespace_error` at :387, `rename_conflicts` at :216-235).
- `LK` = `conformance/links.rs` (hard links; error rows at :17, :25-27).
- `ATTR` = `conformance/attributes.rs`; `TIME` = `times.rs`; `SPC` = `special.rs`, `special/compounds.rs`, `special/modes.rs`; `OWN` = `namespace/owners.rs`; `DEV` = `namespace/devices.rs`; `MOV` = `namespace/moves.rs`; `PAG` = `wire/pagination.rs` and `pagination/mutation.rs`; `ISO` = `wire/isolation.rs`; `UTF` = `wire/utf8.rs`.
- Unit: `vol.rs` = `crates/glidenfs/src/volume.rs` tests (:963 `component_limits_apply_after_xdr_decoding`, :1063 `putfh_rejects_impossible_handle_lengths`, :1085 `name_is_one_component`, :1095 `rapid_mutations_advance_change...`, :1130 `parent_follows_rename_and_stops_at_export_root`, :1183 `unlinked_handle_expires_after_last_link`); `at.rs` = `volume/attrs.rs` tests (:414-:575 verify/bitmap/special-type/create/direction tests, :703 `readdir_returns_every_name_once...`, :719 `readdir_distinguishes_stale_verifiers_and_invalid_cookies`, :807 `readdir_only_pins_returned_handles`); `ns.rs` = `volume/namespace.rs` tests (:508-660); `acc.rs` = `volume/access.rs` test (:79-103); `cache.rs` tests = `volume/cache/tests.rs` (:73, :99, :131, :281); `nfs.rs` tests = `nfs/tests.rs` (:197, :641, :792).
- Paths: `vol.rs` = `crates/glidenfs/src/volume.rs`; `ns.rs`, `at.rs`, `acc.rs`, `cache.rs`, `rec.rs` (recovery.rs) under `volume/`.

## 2. Obligation table

D = disposition (A applicable, C client-only, I inapplicable). Cmp = needs a
Linux-nfsd or real-client comparison. Status: covered, gap, suspected-bug (NB-n,
section 3). "Proof" names the decision a Verus kernel or Stateright model
should own (section 4); no namespace kernel exists today (`crates/kernels/src`
has commit, grace, reply, session_replay, shares only).

### 2.1 Filehandle operations and rules (NF)

| id | RFC and quote | kw | party | D | production path | existing check | Cmp | proof | status |
|---|---|---|---|---|---|---|---|---|---|
| NF-01 | §18.21.3 PUTROOTFH "replaces the current filehandle with the filehandle that represents the root of the server's namespace. From this filehandle, a LOOKUP operation can locate any other filehandle" | unkeyed | S | A | `vol.rs:554` (Pseudo), LOOKUP `v000` `vol.rs:498-503` | NS:285-306 (PUTROOTFH, LOOKUP v000, GETFH, LOOKUPP, GETFH); pynfs LKPP4 | n | K1 | covered |
| NF-02 | §18.21.3 "PUTROOTFH also clears the current stateid" (same text in §18.19.3 PUTFH, §18.20.3 PUTPUBFH; canonical row for all three) | unkeyed | S | A | `vol.rs:494-497` `set()` sets `state=None`; used by PUTFH/PUTROOTFH/PUTPUBFH/LOOKUP/LOOKUPP/CREATE | none (ST-S19 asserts the same effect for stateid use; no namespace test sets a stateid then runs PUTFH/PUTROOTFH/LOOKUP/LOOKUPP/CREATE) | n | K1 | covered (`volume/namespace_gaps.rs`) |
| NF-03 | §18.20.3 PUTPUBFH "replaces the current filehandle with the filehandle that represents the public filehandle" | unkeyed | S | A | `vol.rs:554` same arm as PUTROOTFH | NS:304-309 (public FH equals root) | n | - | covered |
| NF-04 | §18.20.3 public and root "SHOULD be equivalent. If not ... MUST be a descendant" | SHOULD/MUST | S | A | equal by construction (`vol.rs:554`) | NS:304-309 | n | - | covered; independent (lin2c): `crates/glidenfs/src/nfs/tests/independent_c.rs::nf_04_the_public_filehandle_is_the_root_or_a_descendant_of_it` |
| NF-05 | §18.19.3 PUTFH "replaces the current filehandle with the filehandle provided as an argument" | unkeyed | S | A | `vol.rs:555-562` (pseudo id, else `lookup`) | `vol.rs:1063-1083` (put(pseudo), put(root.id) succeed); pynfs PUTFH1a-1s (`pynfs.tsv`, extended/tree); every wire test | n | K1 | covered |
| NF-06 | §18.19.3 PUTFH WRONGSEC when the mechanism does not meet the requirements | MUST | S | I | applicable on an RPCSEC_GSS export, for a service `--krb5-services` does not accept (placed per §2.6.3.1.1); a wrong flavor is rejected at RPC | canonical TI-08 | y | - | covered (see TI-08) |
| NF-07 | XDR `nfs_fh4 = opaque<NFS4_FHSIZE>` (128): longer than 128 bytes is malformed (BADXDR) | MUST | S | A | `vol.rs:556` `x.opaque(128)` | `vol.rs:1077` tests length 128 (BADHANDLE), never 129 | n | - | covered (`volume/namespace_gaps.rs`) |
| NF-08 | §15.1.2.1 BADHANDLE "illegal NFS filehandle ... failed internal consistency checks" | MUST | S | A | `vol.rs:415-419` accepts only 16 bytes (and the 8-byte ephemeral root id, `vol.rs:274-276`) | `vol.rs:1063-1083` lengths 0,3,7,9,15,17,128 give 10001; pynfs PUTFH2 | n | K1 | covered; independent (lin2c): `crates/glidenfs/src/nfs/tests/independent_c.rs::nf_08_a_handle_the_server_never_issued_is_never_accepted` |
| NF-09 | §15.1.2.1 "Once accepted as valid (by PUTFH), no subsequent status change can cause this error" | unkeyed | S | A | the only `10001` is `vol.rs:418` (PUTFH path) | none across eviction or restart | n | K1 | covered: `crates/glidenfs/src/nfs/tests/volume/attrs.rs::at_no_operation_after_an_accepted_putfh_answers_badhandle` (issued handles, before and after REMOVE; eviction and restart are not exercised) |
| NF-10 | §15.1.2.7 and §4.2.2 "presented with a persistent filehandle that refers to a deleted object, it MUST return NFS4ERR_STALE" | MUST | S | A | `vol.rs:404-413` `retire`, `cache.rs:231-246` `route`, `cache.rs:327` `resolve` | `vol.rs:1183` asserts `Err(STALE)` after the last link of a file (also via rename-over); REMOVE of a **directory** handle not tested | n | - | covered (file); gap (directory) |
| NF-11 | §4.2.2 persistent fh "If the server restarts, the NFS server MUST honor the same filehandle value" | MUST | S | A, conditional on the fh_expire_type claim (NF-13) | recovery export: id = blake3_keyed(key, btime, native handle) `rec.rs:48-62`, key from `.glidenfs-key`; default export: random key and 8-byte random root `vol.rs:274-276` | `restart.md` recording (original FH reused after restart, `results.md` CLAIM_PREVIOUS line); no unit assertion that GETFH before == PUTFH-accepted after for every object kind | y | - | covered: `crates/glidenfs/src/nfs/tests/volume/persist.rs::nf_persistent_filehandles_are_honored_after_a_restart` (loop-mounted ext4 fixture `volume/ext4.rs`, in-process restart; every object kind, hard link, protocol-created directory, STALE after REMOVE) |
| NF-12 | §4.2.1 "If two filehandles from the same server are equal, they MUST refer to the same file" | MUST | S | A | 128-bit keyed hash, collision detection at scan `cache.rs:63` (STALE on inode mismatch) | none (assumption: blake3 collision resistance; runtime guard only in `Catalog::remember`) | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/attrs.rs::at_distinct_objects_get_distinct_handles_and_hard_links_share_one` (unique_handles TRUE, §5.8.1.10); independent (lin2c): `crates/glidenfs/src/nfs/tests/independent_c.rs::nf_12_equal_handles_refer_to_the_same_file` |
| NF-13 | §5.8.1.3 / §4.2.3 + erratum 7324: `fh_expire_type` must describe real behavior; `FH4_VOLATILE_ANY` = 0x2 | MUST | S | A | `at.rs:261` always returns 2 (VOLATILE_ANY, not NOEXPIRE_WITH_OPEN) | none; canonical TI-07 / SB-T7 for FHEXPIRED never returned | y | - | FIXED NB-2 (advertisement) |
| NF-14 | §4.2.3 volatile FH that "can expire while open": "the server should deny a RENAME or REMOVE that would affect an OPEN file ... should deny all RENAME or REMOVE requests during the grace period" | SHOULD | S | A (given the advertised type) | REMOVE `vol.rs:639-662` and `ns.rs:402-478` take no look at `opens` or grace; `retire` keeps the handle (`vol.rs:404`) | none | y | - | FIXED NB-2 (advertisement) |
| NF-15 | §4.2.1 same object via two paths "SHOULD return the same filehandle" (hard links) | SHOULD | S | A | id from inode identity, not path | LK (both names yield the same handle, protocol.md "Hard links") | n | - | covered |
| NF-16 | §15.1.2.5 NOFILEHANDLE "logical current or saved filehandle ... is required ... and is not set" | MUST | S | A | `vol.rs:485-487` `handle()`; `namespace_pair` `ns.rs:394-401` | NS:310-326 covers SAVEFH, RESTOREFH, SECINFO, SECINFO_NO_NAME only; pynfs LKPP3 (LOOKUPP), RNM4 (RENAME saved). No test for GETFH, LOOKUP, GETATTR, VERIFY, NVERIFY, READDIR, READLINK, ACCESS, CREATE, LINK (saved and current), REMOVE, SETATTR | n | K1, K5 | covered (`volume/namespace_gaps.rs`) |
| NF-17 | §18.8.3 GETFH returns the current fh; "On success, the current filehandle retains its value" | unkeyed | S | A | `vol.rs:610-613` | NS:317-326 and every wire test decode GETFH; `vol.rs:1167-1174` (pseudo and root ids) | n | - | covered |
| NF-18 | §18.8.3 GETFH "REQUIRED or RECOMMENDED to immediately follow" some operations; "servers are free to reject" | MAY | S | I | server does not reject a missing GETFH | - | n | - | covered (I, no rule imposed) |
| NF-19 | §18.8 GETFH of the pseudo-root returns a handle PUTFH accepts | unkeyed | S | A | `vol.rs:610-612` | `vol.rs:1167-1174` | n | - | covered |
| NF-20 | §18.28.3 SAVEFH "saves the current filehandle" | unkeyed | S | A | `vol.rs:563` | `vol.rs:1145-1163` (SAVEFH then RESTOREFH+GETFH returns the saved id) | n | K1 | covered |
| NF-21 | §18.28.3 SAVEFH "and stateid" | unkeyed | S | A | `vol.rs:563` saves `self.state` | none (protocol.md "Opens, locks and current state" lists the OPEN A, SAVEFH, OPEN B, RESTOREFH, READ test as open) | n | K1 | covered (`volume/namespace_gaps.rs`) |
| NF-22 | §18.28.3 "If a previous filehandle was saved, then it is no longer accessible" | unkeyed | S | A | `vol.rs:563` overwrite | none | n | K1 | covered (`volume/namespace_gaps.rs`) |
| NF-23 | §18.28.3 SAVEFH retains the current fh; no current fh gives NOFILEHANDLE | unkeyed | S | A | `vol.rs:563` | NS:318 (`(None,[32]) -> NO_FH`) | n | K1 | covered |
| NF-24 | §18.27.3 RESTOREFH "sets the current filehandle ... to the values in the saved filehandle" | unkeyed | S | A | `vol.rs:564-568` | `vol.rs:1145-1163`; `cache.rs tests:73` (saved handle survives PUTROOTFH) | n | K1 | covered |
| NF-25 | §18.27.3 RESTOREFH sets the current **stateid** to the saved stateid | unkeyed | S | A | `vol.rs:567` | none (same open test as NF-21) | n | K1 | covered (`volume/namespace_gaps.rs`) |
| NF-26 | §18.27.3 "If there is no saved filehandle ... NFS4ERR_NOFILEHANDLE" | MUST | S | A | `vol.rs:565` `ok_or(NO_FH)` | NS:319 (`(dir,[31]) -> NO_FH` for GlideNFS; Linux 10030, recorded as superseded error) | n | K1 | covered |
| NF-27 | §15.1.2.7 a saved fh whose object was removed later in the compound is STALE at its next use | MUST | S | A | `vol.rs:564-568` clones the `Arc<Node>` with no revalidation; GETATTR on a detached O_PATH node returns nlink 0 | `results.md` "saved-handle after last link removal": STALE only at a fresh PUTFH; commit lane keeps STALE-at-COMMIT open | y | K1 | covered (`volume/namespace_gaps.rs`) |
| NF-28 | §16.2.3.1.1 current and saved fh start unset in each COMPOUND and never leak | unkeyed | S | A | `vol.rs:334-343` fresh `Files` per compound | NS:310-326 run after earlier compounds on the same session and still expect NO_FH | n | - | covered |
| NF-29 | §16.2.3.1.1 SECINFO/SECINFO_NO_NAME consume the current fh; saved fh survives | unkeyed | S | A | `vol.rs:571-609` | NS:451-456 (consumed current FH gives NO_FH), NS:440-460 restore variant | n | K1 | covered |
| NF-30 | §4.2.1 export confinement: a handle minted by another export never resolves | INV | S | A | per-export `Volume`, keyed ids, `route` miss gives STALE | canonical TI-05/TI-06; ISO:42-44 (foreign FH gives STALE) | n | - | covered; independent (lin2c): `crates/glidenfs/src/nfs/tests/independent_c.rs::nf_30_another_exports_handles_never_resolve` |

### 2.2 LOOKUP, LOOKUPP and component names (NL)

| id | RFC and quote | kw | party | D | production path | existing check | Cmp | proof | status |
|---|---|---|---|---|---|---|---|---|---|
| NL-01 | §18.13.3 LOOKUP "if the object exists, the current filehandle is replaced with the component's filehandle" | unkeyed | S | A | `vol.rs:569`, `child` `vol.rs:498-507`, `open_child` `vol.rs:388` | NS:285-306 (LOOKUP v000 returns the volume handle), wire tests LOOKUP every item; no pynfs LOOKUP case | n | K1 | covered |
| NL-02 | §18.13.3 on failure "the current filehandle will be unchanged" | unkeyed | S | I | COMPOUND stops at the first failure (§16.2.3) so the value is unobservable except on replay | - | n | - | covered (I) |
| NL-03 | §18.13.3 "zero-length string ... NFS4ERR_INVAL" | MUST | S | A | `vol.rs:451-453` `component()` | `vol.rs:1087` (`component(&[0;4]) == INVAL`); NS:327 (SECINFO empty name = 22); pynfs RNM6/RNM7 (RENAME). LOOKUP op itself is not driven with an empty name on the wire | n | K2 | covered (unit, shared function) |
| NL-04 | §18.13.3 "if any component does not obey the UTF-8 definition, the error NFS4ERR_INVAL"; §14.5 "should return NFS4ERR_INVAL" for invalid UTF-8 | MUST | S | A, **documented departure** (`protocol.md` RNM8/RNM9: names are bytes, never claim UTF-8-only) | `vol.rs:444-457` has no UTF-8 check; `fs_charset_cap` (76) not in `supported()` (`at.rs:149-156`), so a client cannot learn this (§14.4: CONTAINS_NON_UTF8 would be the honest answer) | pynfs RNM8/RNM9 and COMP3 (red on both servers by policy, `suite.md:242-257`); UTF wire probes | y | K2 | covered: crates/glidenfs/src/nfs/tests/volume/handles.rs::non_utf8_names_round_trip_and_fs_charset_cap_declares_them (lead decision D-1: 14.4 allows non-UTF-8 when CONTAINS_NON_UTF8 is advertised); pynfs RNM8/RNM9/COMP3 red by policy |
| NL-05 | §18.13.4 "NFSv4.1 assigns no special semantics to [`.` and `..`]. The LOOKUPP operator must be used" | unkeyed | S | A | `vol.rs:454-456` returns BADNAME (10041), legal per §14.5 ("prohibitions of `.` and `..` as file names") and listed for LOOKUP in §15.2 | `vol.rs:1085-1093` asserts 10041 for `..`, `.`, `/`, `other/path`, NUL | n | K2 | covered |
| NL-06 | §14.5 / §15.1.7.2 BADNAME for a valid name the filesystem cannot hold (`/`, NUL) | SHOULD | S | A | same | `vol.rs:1085-1093` | n | K2 | covered |
| NL-07 | §15.1.7.3 NAMETOOLONG above maxname (255), checked after XDR decode (component4 has no XDR bound) | MUST | S | A | `vol.rs:444-450` | `vol.rs:963-973`; NS:376-377 (255 gives NOENT, 256 gives 63, for LOOKUP and SECINFO) | n | K2 | covered |
| NL-08 | §18.13.4 "this operation does not follow symbolic links" | unkeyed | S | A | `vol.rs:394-403` O_PATH, `NOFOLLOW`, `RESOLVE` (`vol.rs:41-44`) | none (NS:356-363 creates a symlink but obtains its handle from CREATE, never from LOOKUP) | n | - | covered: crates/glidenfs/src/nfs/tests/volume/namespace.rs::ns_lookup_of_a_symlink_names_the_link_not_its_target + crates/glidenfs/src/nfs/tests/volume/escape.rs::nl_27_operations_through_a_symlink_handle_name_the_right_status |
| NL-09 | §18.13.4 "If the current filehandle supplied is not a directory but a symbolic link, the error NFS4ERR_SYMLINK is returned ... For all other non-directory file types, NFS4ERR_NOTDIR" | MUST | S | A | `vol.rs:498-507`: `open_child` calls `openat2(dirfd = symlink O_PATH fd)`, ENOTDIR maps to 20 (`vol.rs:70`); no symlink pre-check (compare `parent()` `vol.rs:515-517`) | none; no pynfs LOOKUP case | y | K1 | FIXED NB-1 (test `lookup_and_link_on_a_non_directory_current_handle`) |
| NL-10 | §18.13.3 "does not exist or ... no permission to evaluate the component": error returned (NOENT, ACCESS) | MUST | S | A | `vol.rs:394-403` errno map `vol.rs:58-84` | NOENT: NS:329-330; ACCESS on a search-denied directory: none | n | K5 | covered (NOENT); gap (ACCESS); independent (lin2c): `crates/glidenfs/src/nfs/tests/independent_c.rs::nl_10_lookup_in_a_search_denied_directory_is_access` |
| NL-11 | §18.13.4 "LOOKUP requests [can] cross mountpoints"; §15.2 LOOKUP list has no XDEV | unkeyed | S | A | pseudo to `v000` only (`vol.rs:500`); an in-export mount point gives XDEV (`RESOLVE` has NO_XDEV, `vol.rs:41-44`, XDEV maps `vol.rs:68`) | pseudo crossing: NS:285-306, pynfs LKPP4; in-export mount point: none | y | K5 | covered: crates/glidenfs/src/nfs/tests/volume/names.rs::ns_a_mount_point_in_the_export_is_refused_with_a_listed_status (NB-9 fixed: ACCESS for LOOKUP/REMOVE on a mount point) |
| NL-12 | §18.13 WRONGSEC | SHOULD | S | I | TI-08 | canonical TI-08 | y | - | covered (see TI-08) |
| NL-13 | pseudo-root LOOKUP of any name but `v000` gives NOENT; other exports' names never visible | INV | S | A | `vol.rs:500-501` | canonical TI-10 (gap) | n | K1 | covered (`nl_13_the_pseudo_root_resolves_exactly_one_name`, `nfs/tests/volume/escape.rs`) |
| NL-20 | §18.14.3 LOOKUPP "assigns the filehandle for its parent directory to be the current filehandle" | unkeyed | S | A | `vol.rs:508-541`, `cache.rs:357` `cold_parent` | pynfs LKPP1d; `vol.rs:1157-1166` (kid to b, b to root, root to pseudo); `cache.rs tests:131` (evicted parent) | n | K4 | covered |
| NL-21 | §18.14.3 "NFS4ERR_NOENT will be returned by the server when the current filehandle is at the root or top of the server's file tree" | MUST | S | A | `vol.rs:509-511` (Pseudo: NOENT) | `vol.rs:1166`; NS:317 (`(root,[16]) -> NOENT`); pynfs LKPP2 | n | K4 | covered |
| NL-22 | §18.14.3 non-directory gives NOTDIR; §15.2 LOOKUPP lists SYMLINK for a symlink; erratum 2299 (RFC 5661) PARENT needs a directory | MUST | S | A | `vol.rs:513-523` | NS:362-363 (symlink gives 10029), `vol.rs:1147`; pynfs LKPP1r/1f/1s/1b/1c/1a (`pynfs.tsv`, tree suite); NS:319-320 (SECINFO_NO_NAME PARENT regular file gives NOTDIR) | n | K4 | covered |
| NL-23 | §18.14.3 "LOOKUPP will also cross mountpoints" (v000 up to the pseudo-root) | unkeyed | S | A | `vol.rs:511` | NS:285-306 | n | K4 | covered |
| NL-24 | §18.14.3 LOOKUPP follows a directory that was renamed to another parent | unkeyed | S | A | `vol.rs:526-540` + `cache.rs:357-380` | `vol.rs:1130-1183`; MOV (three-client overlap, protocol.md "Renaming directories") | n | K4 | covered |
| NL-25 | SECURITY: LOOKUPP never yields a handle outside the export: a directory handle whose kernel `..` leaves the export (directory moved or mounted away, or removed) gives STALE or DELAY, never the outside parent | INV | S | A | `vol.rs:526-540` `openat2("..")` then `cold_parent` accepts only a pinned object or the catalog parent whose key equals the observed parent (`cache.rs:357-380`); `nlink==0` gives STALE (`vol.rs:524`) | none for "moved out of the export"; `vol.rs:1130` and `cache.rs tests:131` cover moves inside the export only | y | K4 | FIXED c4fce3a (LOOKUPP and SECINFO_NO_NAME(PARENT) of a moved-out directory: STALE, not DELAY; wire test nfs/tests/independent_b.rs::nl_25_parent_of_a_directory_moved_out_mid_compound_is_noent_or_stale); covered: crates/glidenfs/src/nfs/tests/volume/handles.rs::lookupp_after_directory_leaves_the_export_never_reaches_outside, a_held_handle_whose_directory_left_the_export_is_stale |
| NL-26 | SECURITY: export root LOOKUPP returns the pseudo-root and the pseudo-root has no parent | INV | S | A | `vol.rs:511` (`Arc::ptr_eq(dir, root)`) | `vol.rs:1163-1166`; NS:317 | n | K4 | covered |
| NL-27 | SECURITY: a symlink planted in a directory (relative, absolute, `..` text) or swapped for a directory mid-operation cannot make LOOKUP, CREATE, REMOVE, RENAME, LINK, OPEN or READLINK touch an object outside the export | INV | S | A | `vol.rs:394-403` (BENEATH, NO_MAGICLINKS, NO_XDEV, NOFOLLOW), `reopen` regular files only `vol.rs:458-475`, link source via `/proc/self/fd` `ns.rs:495-497` | none dedicated (a test would create `l -> /etc`, `l -> ..`, then run each op on `l` and `l/x`) | n | - | covered: crates/glidenfs/src/nfs/tests/volume/escape.rs::nl_27_operations_through_a_symlink_handle_name_the_right_status, crates/glidenfs/src/nfs/tests/volume/escape.rs::ti_22_a_directory_swapped_for_a_symlink_is_a_symlink_not_its_target, open_through_a_planted_symlink_is_refused (assert is_err and that outside files are unchanged; mid-compound move not rechecked per namespace-2 note) |
| NL-28 | SECURITY: hard links cannot reach across exports: startup refuses a file with links outside the export; runtime LINK is confined to one `Volume` | INV | S | A | `rec.rs:130-143` (`hard link outside export`), `vol.rs:394` pair is within one compound's volume | `cache.rs tests:281` (`refuse_names_shared_across_export_boundaries`); a link created externally after startup is out of scope (trusted fs) | n | - | covered |

### 2.3 Attributes (NA)

| id | RFC and quote | kw | party | D | production path | existing check | Cmp | proof | status |
|---|---|---|---|---|---|---|---|---|---|
| NA-01 | §5.6 / §18.7.3 "All servers MUST support the REQUIRED attributes": ids 0-11, 19, 75 | MUST | S | A | `at.rs:149-156` `supported()` lists all 14 | LK requests all 40 readable advertised attributes; no test pins the 14 REQUIRED ids against RFC Table 4 | n | K6 | covered: `crates/glidenfs/src/nfs/tests/volume/attrs.rs::at_attribute_table_against_getattr_setattr_verify_and_nverify` + `crates/glidenfs/src/nfs/tests/volume/attrs.rs::at_suppattr_exclcreat_is_a_subset_of_the_supported_attributes` |
| NA-02 | §18.7.3 "MUST return a value for each attribute that the client requests if ... supported"; "MUST NOT return the attribute value and MUST NOT set the attribute bit" if unsupported | MUST | S | A | `at.rs:243-248` `supported() & requested`, arms `at.rs:258-316` cover every supported readable bit | LK (40 attributes before/during/after LINK vs backing inode); ATTR (5-word bitmap, unknown bits omitted) | n | K6 | covered |
| NA-03 | §18.7.3 "MUST return an error if it supports an attribute ... but cannot obtain its value" | MUST | S | A | `at.rs:277-285` `fstatvfs` with `?` | none | n | - | covered: `nfs/tests/volume/faults.rs::nf_a_statistics_attribute_that_cannot_be_read_fails_the_getattr` (fault point `statvfs`, `durable/fault.rs`) |
| NA-04 | §18.7.3 current fh retains its value | unkeyed | S | A | `at.rs:229-232` | LK/NS follow GETATTR with GETFH | n | - | covered |
| NA-05 | §5.5 "attempts to ... get a set-only attribute ... MUST return NFS4ERR_INVAL" (bits 48, 54, 63, 70, 72, 74) | MUST | S | A | `at.rs:95`, `Bitmap::readable` `at.rs:118-123` | ATTR (GETATTR and READDIR reject all six, protocol.md "Attribute direction") | y | K6 | covered |
| NA-06 | §5.5 set of a get-only attribute gives INVAL | MUST | S | A | `ns.rs:138-176` | `at.rs:536-553` asserts INVAL for 55 get-only ids | n | K6 | covered |
| NA-07 | §18.30.4 "If the server does not support an attribute as requested ... SHOULD return NFS4ERR_ATTRNOTSUPP": SETATTR of acl 12, archive 14, hidden 25, mimetype 32, system 46, time_backup 49, time_create 50, dacl 58, sacl 59, retention_hold 73 | SHOULD | S | A | `ns.rs:196-203` default arm | `ns.rs:632-660` (bit 74 only) and SPC compounds (mimetype on VERIFY); no per-attribute SETATTR sweep | y | K6 | covered (`volume/namespace_gaps.rs`) |
| NA-08 | §18.30.3 attrsset "is a subset of the attrmask"; "MUST NOT include attribute bits not requested"; equal masks give OK | MUST | S | A | `ns.rs:271` | `nfs.rs tests:197`, `:641` (failure carries a bitmap); SPC (applied bitmaps for modes and times); TIME | n | - | covered |
| NA-09 | §18.30.4 SETATTR "is not guaranteed to be atomic ... reply always includes ... the list of attributes that were set" | unkeyed | S | A | `ns.rs:271-296`; `nfs.rs:~258` writes an empty bitmap on early failure | `nfs.rs tests:197`, `:641` | n | - | covered |
| NA-10 | §18.30.4 owner equal to the current owner: "the server SHOULD allow the operation to succeed" | SHOULD | S | A | `ns.rs:77-90` `check_ownership`: any owner or group on an inode not owned by the server euid is PERM, even when the value equals the current one | OWN (repeats of assigned ids succeed on owned objects; foreign-owned same-value not tested) | y | - | decided (12-22, real file owners): a user who does not own the file may not set its owner, even to the current value (PERM, as Linux nfsd; §18.30.4 is a SHOULD): crates/glidenfs/src/nfs/tests/volume/handles.rs::setting_any_owner_on_a_foreign_file_is_perm |
| NA-11 | §5.9 numeric owner and group strings; BADOWNER for names that cannot be mapped | unkeyed | S | A | `ns.rs:66-75` | `ns.rs:559-578` (`numeric_ids_round_trip...`); OWN | n | - | covered; independent (lin2c): `crates/glidenfs/src/nfs/tests/independent_c.rs::na_11_unmappable_owner_strings_are_badowner_and_returned_ones_round_trip` |
| NA-12 | §6.2.4 "MUST return NFS4ERR_INVAL if bits other than those defined above are set in a SETATTR, CREATE, OPEN, VERIFY, or NVERIFY" | MUST | S | A | `ns.rs:167-170`, `at.rs:182-186` | `ns.rs:580-593` (bits 12..31 for SETATTR), SPC `modes.rs` (CREATE, OPEN, SETATTR, VERIFY, NVERIFY) | y | K6 | covered |
| NA-13 | §6.2.4 mode bits: SUID/SGID requested | unkeyed | S | A | `ns.rs:172` silently masks `mode & 0o1777` yet reports bit 33 in attrsset | `ns.rs:580-593` asserts `mode & !0o6000`; no wire check of attrsset versus GETATTR after a set-ID request | y | - | covered: crates/glidenfs/src/nfs/tests/volume/namespace.rs::ns_setattr_mode_grants_set_id_and_ignores_the_stateid_without_size (attrset names mode, file shows no set-ID) + crates/glidenfs/src/nfs/tests/independent_b.rs::na_12_undefined_mode_bits_are_inval_in_setattr_create_verify_nverify; 12-26 (LTP mknod05): CREATE no longer drops set-ID bits, every create kind has the mode asked: crates/glidenfs/src/nfs/tests/volume/open.rs::every_create_kind_keeps_the_mode_asked_and_takes_the_setgid_folders_group (plant create_drops_set_id); 12-26 (audit 12, IB): the server's mode fix-up no longer takes a setgid the kernel gave from a caller outside the group: crates/glidenfs/src/nfs/tests/volume/open.rs::a_create_keeps_the_setgid_a_local_create_keeps (plants create_remode_drops_setgid, unnamed_file_made_without_set_id) |
| NA-14a | §5.8.1.4 change "determine if file data, directory contents, or attributes ... have been modified" | MUST | S | A | `vol.rs:131-148` `modify`, `mutate_namespace` `vol.rs:150-170` | `vol.rs:1095` (rapid same-tick); LK (change across link counts 1,2,1); SPC; MOV; PAG | n | K8 | covered |
| NA-14b | §5.8.1.4 change must not repeat a prior value for different state, across eviction and restart | MUST | S | A | `seed_change` = ctime in ns (`vol.rs:172-178`); eviction keeps `entry.change` (`cache.rs:171-199`), restart reseeds from ctime | none (protocol.md: "Cross-restart stability and concurrency need more coverage"); depends on the filesystem clock never stepping back | y | K8 | fixed: `change` = `epoch << 40 | sequence` (`crates/kernels/src/change.rs`, Verus; mutants `mut_change_seed_ignores_epoch`, `mut_change_advance_leaks_epoch`, `mut_change_seed_ignores_nonce`). A volume restored from an older copy repeats the epoch, so the sequence starts at 39 random bits (wirefx `restored`). The epoch is the export's durable write-verifier counter, fsynced before serving; the clock is not read. Wire tests: `crates/glidenfs/src/nfs/tests/volume/persist.rs::na_14b_the_change_attribute_never_repeats_across_a_restart` (red before: AWS 2026-12-20) and `..._across_an_eviction`. Not advertised: change_attr_type |
| NA-15 | §5.8.1.4 time_metadata as change only if it cannot update faster than its resolution | MAY | S | I | `change` is a counter, not ctime | - | n | - | covered (I) |
| NA-16 | §5.8.1.9 fsid distinct per file system; pseudo-root differs from the export | unkeyed | S | A | `at.rs:263-266` (1,0 real; 0,0 pseudo) | NS:285-306 | n | - | covered |
| NA-17 | §5.8.1.10 unique_handles TRUE implies one handle per object | unkeyed | S | A | `at.rs:263` | LK (both names same handle) | n | - | covered |
| NA-18 | §18.23.3 / §5.8.1.12 rdattr_error: "the server can instead return the attribute rdattr_error" for a per-entry failure | unkeyed | S | A | `at.rs:264` always encodes 0; any entry failure aborts READDIR (`at.rs:351-360`, `?` on `child_descriptor` / `entry_snapshot`) | none | y | K3 | covered: crates/glidenfs/src/nfs/tests/volume/names.rs::ns_readdir_reports_a_failed_entry_in_rdattr_error_only_when_asked (NB-6 fixed) |
| NA-19 | §5.8.1.13 filehandle attribute equals GETFH for the object | unkeyed | S | A | `at.rs:274-279`, deferred pin `at.rs:361-372` | LK (attribute 19 among the 40, regular file only); `at.rs:807` (counts, not equality) | n | - | covered (regular file); gap (directory, symlink, FIFO, pseudo, cold) |
| NA-20 | §5.8.1.1 supported_attrs reflects exactly what GETATTR honors, including set-only attributes | MUST | S | A | `at.rs:149-156` includes 48 and 54 | TIME ("require cansettime and both set-only attributes in supported_attrs") | n | K6 | covered |
| NA-21 | §5.8.1.14 suppattr_exclcreat | MUST | S | I | OPEN lane (`creation.rs`) | `exclusive.rs` | y | - | covered (other lane) |
| NA-22 | claimed versus honored values: maxlink 65000 (`at.rs:287`), maxread/maxwrite 65536 (`at.rs:288-289`), time_delta 1 ns (`at.rs:307`), space and file counts from the export root (`at.rs:277-285`), numlinks of the pseudo-root = export root's (`at.rs:233-239`) | MUST | S | A | as listed | none compares any of these with the backing filesystem or the negotiated channel | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/attrs.rs::at_filesystem_attributes_agree_with_the_backing_file_system` (files and space totals equal statvfs, avail <= free <= total, numlinks <= maxlink, time_delta valid; maxread/maxwrite against a negotiated channel are not compared in process); independent (lin2c): `crates/glidenfs/src/nfs/tests/independent_c.rs::na_22_a_request_of_the_advertised_maximum_size_is_served` |
| NA-23 | §5.8.2.23 mounted_on_fileid of a file system root is "the fileid of the underlying directory" | SHOULD | S | A | `at.rs:274` returns the root's own inode (`20 \| 55`) | none | y | - | fixed: the export root reports the pseudo-fs directory's fileid (reading: the pseudo-fs holds one directory, the pseudo root, that names the export); RED before, `crates/glidenfs/src/nfs/tests/volume/namespace.rs::ns_mounted_on_fileid_of_the_export_root_is_the_pseudo_fs_directory_fileid` |
| NA-24 | §5.8.2.2 cansettime TRUE and both settime4 forms honored | unkeyed | S | A | `ns.rs:43-61` | TIME | n | - | covered |
| NA-25 | §3.3.7 bitmap4 counted words; trailing zero words allowed; a set bit beyond local range is ATTRNOTSUPP on update and comparison, ignored on GETATTR/READDIR | unkeyed | S | A | `at.rs:97-137` | ATTR; `at.rs:555-575` | y | K6 | covered |
| NA-26 | §3.2 fattr4 `attrlist4` is values in increasing bit order, XDR aligned, length-prefixed | unkeyed | S | A | `at.rs:241-317` (`out.patch(size)`) | LK/ATTR decode independently | n | - | covered |
| NA-27 | pseudo-root attributes (size, times, owner, mode 0555, fileid 1) are fabricated from the export root | unkeyed | S | A | `at.rs:233-239`, `at.rs:271` | NS asserts fsid and maxname only | n | - | covered: `crates/glidenfs/src/nfs/tests/volume/attrs.rs::at_the_pseudo_root_attributes_describe_a_read_only_directory_of_its_own`; independent (lin2c): `crates/glidenfs/src/nfs/tests/independent_c.rs::na_27_ms01_every_attribute_returned_is_one_supported_attrs_names` |
| NA-28 | §18.30.3 SETATTR "stateid ... MAY be zero when size is not set"; GlideNFS ignores any 16 bytes when size is unset | MAY | S | A | `ns.rs:213` | none (state lane: ST rows) | n | - | covered (`volume/namespace_gaps.rs`) |
| NA-29 | §18.30.4 VERIFY immediately followed by SETATTR: server "SHOULD take care to avoid such delays" | SHOULD | S | A | no lock spans VERIFY and SETATTR (`ns.rs:229` takes only the SETATTR namespace lock) | SPC compounds (sequential ordering only, protocol.md says no isolation claim) | n | - | closed (decision): no isolation claim between VERIFY and SETATTR (§18.30.4 is advisory); stated in ARCHITECTURE.md |
| NA-30 | §18.30.3 SETATTR of mode and times on all object types; size on a non-regular gives WRONG_TYPE with an empty attrset | MUST | S | A | `ns.rs:226-262` | `at.rs:474-534`; SPC (FIFO, socket, symlink, directory); TIME (five types) | y | - | covered |
| NA-31 | §18.30.3 SETATTR on a directory with a delegation held elsewhere | MUST | S | I | no directory or file delegation is granted (`delegation.md`) | - | n | - | covered (I) |
| NA-32 | §18.30.3 SETATTR mode on a directory that lacks owner r-x | unkeyed | S | A | `volume/execute/objects.rs` | verify/owners/gate.sh | y | - | closed (12-22, real file owners): the mode is applied; the server's scans act as root in the export's namespace and override it |

### 2.4 CREATE, LINK, REMOVE, RENAME (NC)

| id | RFC and quote | kw | party | D | production path | existing check | Cmp | proof | status |
|---|---|---|---|---|---|---|---|---|---|
| NC-01 | §18.4.3 "current filehandle must be a directory ... any other type: NFS4ERR_NOTDIR" | MUST | S | A | `ns.rs:333-336` (`directory()` ENOTDIR) | none for CREATE on a regular file or symlink handle | n | K5 | covered (`volume/namespace_gaps.rs`) |
| NC-02 | §18.4.3 "ordinary file, named attribute, or named attribute directory: BADTYPE" and unsupported types: BADTYPE | MUST | S | A | `ns.rs:312-318` (1,3,4,8,9 give 10007) | `at.rs:431-472` (asserts 10007 and no entry created); DEV (block and char via CREATE) | n | - | covered |
| NC-03 | §18.4.3 existing name gives EXIST | MUST | S | A | `ns.rs:341-352` | `at.rs:470` (`create(...) == 17` for FIFO and socket) | n | - | covered |
| NC-04 | §18.4.3 cinfo for the directory with atomic flag | unkeyed | S | A | `ns.rs:380`, `vol.rs:476-480` (atomic always 1, true under the directory lock against other NFS operations) | LK/MOV/DEV compare `change_info` with GETATTR | n | K8 | covered |
| NC-05 | §18.4.3 "the current filehandle is replaced by that of the new object" | MUST | S | A | `ns.rs:376-379` | `at.rs:431-472` (`node.id == open_child.id`) | n | - | covered |
| NC-06 | §18.4.3 reply "attribute mask signifying which attributes were successfully set" | MUST | S | A | `ns.rs:381` (symlink: empty) | `at.rs:431-472` (`mask == 1<<33`); SPC | n | - | covered |
| NC-07 | §18.4.3 owner and group derived from the credentials when absent ("MUST derive") | MUST | S | A | kernel semantics of the server euid/egid (`ns.rs:93-113`) | OWN (setgid parent passes its group) | y | - | covered |
| NC-08 | §18.4.3 owner/group the principal may not assign: PERM (also OPEN) | MUST | S | A | `ns.rs:93-113`, `:353` | OWN (four requests each rejected, no name published) | y | - | covered |
| NC-09 | §18.4.3 "createattrs ... may include any writable attribute valid for the object type": time_access_set and time_modify_set are writable and advertised, yet rejected with INVAL | MUST | S | A | `ns.rs:121-127` | TIME and `ns.rs:595-630` assert the rejection (the code's choice) | y | K6 | covered: crates/glidenfs/src/nfs/tests/volume/names.rs::ns_create_and_open_create_apply_client_set_times (NB-5 fixed; attrset asserted for CREATE) |
| NC-10 | §18.4.3 size in createattrs (directory, symlink, FIFO, socket) | unkeyed | S | A | `ns.rs:326-328` INVAL | none | y | K6 | covered (`volume/namespace_gaps.rs`) |
| NC-11 | §18.4.3 symlink content "MUST be in UTF-8" if FSCHARSET_CAP4_ALLOWS_ONLY_UTF8 is set | MUST | S | I | capability not advertised (attribute 76 absent) | - | n | - | covered (I) |
| NC-12 | §18.4.3 directory delegation recall | MUST | S | I | `GET_DIR_DELEGATION` falls into the NOTSUPP arm (`vol.rs:666`) | none | n | - | covered; wire: crates/glidenfs/tests/properties/optional.rs::directory_delegations_are_not_supported (RFC 8881 §18.39 optional, §15.2 NFS4ERR_NOTSUPP; with and without a callback-path signal, any notification set; green on unchanged code) |
| NC-13 | §15.2 CREATE on the pseudo-root gives ROFS | MUST | S | A | `vol.rs:488-492` | none | n | K5 | covered (`volume/namespace_gaps.rs`) |
| NC-20 | §18.9.3 LINK adds a name for the saved fh in the current directory, same file system; current fh stays the target directory | MUST | S | A | `ns.rs:481-505` | LK (same handle both names, directory change, current fh) | n | - | covered |
| NC-21 | §18.9.3 existing newname gives EXIST | MUST | S | A | `linkat` EEXIST | LK:72 (`link_item(..., 17)`) | n | - | covered |
| NC-22 | §18.9.3 cinfo for the target directory | unkeyed | S | A | `ns.rs:503` | LK | n | K8 | covered |
| NC-23 | §15.2 LINK of a directory gives ISDIR | MUST | S | A | `ns.rs:485-487` | LK:17 | n | - | covered |
| NC-24 | §18.9.4 LINK of a symlink, FIFO or socket: no rule forbids it; `link_support` is TRUE | MUST | S | A | `ns.rs:488-490` returns NOTSUPP (10004) for every non-regular type (symlink would be followed by `SYMLINK_FOLLOW` on the `/proc/self/fd` path, FIFO and socket would not) | none | y | K5 | closed (decision): documented limit, LINK of a symlink is NOTSUPP (ARCHITECTURE.md, "Files and locks") |
| NC-25 | §18.9.4 / §18.26.4 LINK or RENAME across the pseudo-root boundary: XDEV | MUST | S | A | `ns.rs:394-401` | LK:25-27 (GlideNFS XDEV, Linux ROFS recorded) | n | - | covered |
| NC-26 | §18.9.4 LINK of a file that was just unlinked (nlink 0, still held by an open or saved handle) | MUST | S | A | `linkat` through `/proc/self/fd` of an unlinked inode gives NOENT | none | y | K5 | covered: crates/glidenfs/src/nfs/tests/volume/namespace.rs::ns_link_of_an_unlinked_object_is_stale and crates/glidenfs/src/nfs/tests/volume/namespace.rs::ns_a_removed_object_is_stale_for_a_fresh_and_a_saved_filehandle |
| NC-27 | §18.9.4 FILE_OPEN restriction on LINK | MAY | S | I | server never restricts | - | n | - | covered (I) |
| NC-30 | §18.26.3 RENAME atomic, same file system; current fh stays the target directory | MUST | S | A | `ns.rs:402-479` | pynfs RNM1a-1s; LK:26-27; MOV (handles after the move) | n | K9 | covered |
| NC-31 | §18.26.3 target exists: "both are non-directories or both are directories and the target MUST be empty"; incompatible gives EXIST | MUST | S | A | `ns.rs:439-455` maps ISDIR/NOTDIR/NOTEMPTY to EXIST | pynfs RNM12-RNM17; NS:216-235 (`rename_conflicts`); protocol.md "Renaming directories" | y | K9 | covered |
| NC-32 | §18.26.3 "existing target is removed before the rename occurs or ... atomically" | MUST | S | A | `ns.rs:434-455` `remove_link` + `renameat` | `vol.rs:1183` (rename over a file, links 2 to 1) | n | K9 | covered |
| NC-33 | §18.26.3 oldname and newname the same file: "RENAME MUST perform no action and return NFS4_OK" | MUST | S | A | `ns.rs:419-427` (POSIX same-inode no-op) | pynfs RNM18, RNM19, RNM20; `vol.rs:1183` (alias renamed onto name) | n | K9 | covered |
| NC-34 | §18.26.3 cinfo for both directories, source first | unkeyed | S | A | `ns.rs:472-477` | MOV (both change_info checked vs GETATTR) | n | K8 | covered |
| NC-35 | §18.26.3 zero-length oldname/newname: INVAL (non-UTF-8: see NL-04) | MUST | S | A | `vol.rs:451-453` | pynfs RNM6, RNM7, RNM10, RNM11 | n | K2 | covered |
| NC-36 | §18.26.3 named attribute across objects gives XDEV | MUST | S | I | named_attr = false (`at.rs:263`) | - | n | - | covered (I) |
| NC-37 | §15.2 RENAME of a directory into its own subtree gives INVAL (via EINVAL) | MUST | S | A | `ns.rs:448` errno 22 | none | n | K9 | covered (`volume/namespace_gaps.rs`); independent (lin2c): `crates/glidenfs/src/nfs/tests/independent_c.rs::nc_37_renaming_a_directory_into_its_own_subtree_is_refused_and_changes_nothing` |
| NC-38 | §18.26.4 RENAME of an open file or onto an open target may be refused with FILE_OPEN | MAY | S | I | never refused; see NF-14 for the volatile-type consequence | - | n | - | covered (I) |
| NC-39 | §15.2 RENAME/LINK with missing or non-directory saved/current handle: NOFILEHANDLE, NOTDIR; pseudo/pseudo gives ROFS | MUST | S | A | `ns.rs:394-401` | pynfs RNM2*/RNM3* (type matrix), RNM4; `ns.rs:542-557` (`missing_handles_and_read_only_pseudoroot`) | n | K5 | covered |
| NC-40 | fail loud: after `renameat` or `linkat` succeeds, later fallible steps (`handles` lock, `catalog.unlink`/`remember`, `?` at `ns.rs:458-466`, `ns.rs:495-497`) must not turn a performed change into an error | MUST | S | A | `ns.rs:432-466`, `ns.rs:492-499`; REMOVE `vol.rs:648-661` (`catalog.unlink`, `retire`, `sync` after `unlinkat`); CREATE `check_ownership(&child)` after publication `ns.rs:355` | `cache.rs tests:99` and `:177` (rejected replacements, reservation refund) cover pre-effect failures only | n | K9 | REMOVED with the handle catalog: nothing fallible but the directory fsync runs after `renameat`, `linkat` or `unlinkat`, and its failure answers IO and fences the export (a change that may not be stable is not acknowledged, §18.3.4) |
| NC-50 | §18.25.3 REMOVE deletes the named entry from the directory | MUST | S | A | `vol.rs:639-662` | `nfs.rs tests:180`; `vol.rs:1183`; NS:216-235; wire cleanup in every test | n | - | covered |
| NC-51 | §18.25.3 cinfo for the directory; "On success, the current filehandle retains its value" | unkeyed | S | A | `vol.rs:661` | cinfo: MOV/DEV; current fh retained: none | n | K1 | covered (cinfo); gap (current fh) |
| NC-52 | §15.2 REMOVE of a non-empty directory gives NOTEMPTY | MUST | S | A | `unlinkat` ENOTEMPTY | NS:235 | n | - | covered |
| NC-53 | §15.2 REMOVE errors: NOTDIR on a non-directory current fh, NOENT, ROFS on the pseudo-root, XDEV not listed | MUST | S | A | `vol.rs:639-646` | none | n | K5 | covered (`volume/namespace_gaps.rs`) |
| NC-54 | §18.25.4 FILE_OPEN restriction on REMOVE | MAY | S | I | never refused (`retire` keeps the handle while opens exist) | - | n | - | covered (I) |

### 2.5 READDIR, READLINK, ACCESS (NR)

| id | RFC and quote | kw | party | D | production path | existing check | Cmp | proof | status |
|---|---|---|---|---|---|---|---|---|---|
| NR-01 | §18.23.3 cookie 0 starts the listing; later cookies and cookieverf come from a prior reply | MUST | S | A | `at.rs:319-398`, `enumerate` `at.rs:52-93` | `at.rs:703` (every name once across tiny pages); PAG | n | K3 | covered |
| NR-02 | §18.23.3 "If the server determines that the cookieverf is no longer valid ... NFS4ERR_NOT_SAME must be returned" | MUST | S | A | `at.rs:342-344` (verifier = directory change) | `at.rs:746`; PAG mutation.rs (CREATE, 16 renames, REMOVE) | y | K3 | covered |
| NR-03 | §18.23.3 "cookieverf field should be set to 0 when the cookie field is zero": GlideNFS returns BAD_COOKIE for cookie 0 with a nonzero verifier | SHOULD (client) | S | A | `at.rs:337-339` | `at.rs:742` asserts the rejection (the code's choice, not RFC-derived) | y | K3 | fixed: cookie 0 with any verifier starts a fresh listing (§18.23.3 verifier "should be" 0; BAD_COOKIE is for an invalid cookie); `crates/glidenfs/src/volume/readdir.rs::readdir_distinguishes_stale_verifiers_and_invalid_cookies` now asserts it (RED before the fix, status 10003) |
| NR-04 | §18.23.3 cookies 1 and 2 "SHOULD NOT be used": reject | SHOULD | S | A | `at.rs:337` | `at.rs:744`; PAG (1, 2, UINT64_MAX give BAD_COOKIE) | y | K3 | covered |
| NR-05 | §18.23.3 "cookie values of zero, 1, and 2 SHOULD NOT be returned" | SHOULD | S | A | `at.rs:62-79` ordinals start at 3 | none asserts every returned cookie is at least 3 | n | K3 | covered (`volume/namespace_gaps.rs`) |
| NR-06 | §18.23.3 "Ideally, the cookie value SHOULD NOT change if the directory is modified"; §18.23.4 "SHOULD make every effort to avoid" an unusable cookie | SHOULD | S | A | cookies are ordinals; the verifier is the directory `change`, bumped by every create, remove, rename, link, and by SETATTR on the directory (`vol.rs:140-148`), so any mutation ends every listing in progress | PAG mutation.rs asserts the NOT_SAME behavior, not liveness | y | K3 + liveness | covered: crates/glidenfs/tests/surface/main.rs::a_listing_continues_across_removes_creates_and_renames (NB-4 fixed) + crates/glidenfs/src/nfs/tests/volume/handles.rs::readdir_continuation_survives_the_removal_of_returned_entries |
| NR-07 | §18.23.3 maxcount "includes the XDR overhead"; TOOSMALL "MUST" when one entry cannot fit | MUST | S | A | `at.rs:328-330`, `:365-371` | `at.rs:807-840` (67 gives 10005 at :828, 68 succeeds); `nfs.rs tests:792`; PAG (each byte limit) | y | K3 | covered |
| NR-08 | §15.2 error precedence: `max < 16` returns TOOSMALL before NOFILEHANDLE and NOTDIR; BAD_COOKIE before NOTDIR on a non-directory | unkeyed | S | A | `at.rs:328` precedes `handle()` `at.rs:331` | none | n | K3, K5 | covered: `crates/glidenfs/src/nfs/tests/volume/attrs.rs::at_readdir_answers_each_of_its_own_errors_for_its_own_condition` (the RFC orders none of NOFILEHANDLE, NOTDIR and TOOSMALL, so no precedence is pinned) |
| NR-09 | §18.23.3 dircount "is a hint"; zero means bound by maxcount | unkeyed | S | A | `at.rs:322` ignored | none | n | - | covered (`volume/namespace_gaps.rs`) |
| NR-10 | §18.23.3 "." and ".." "SHOULD NOT be returned" | SHOULD | S | A | `at.rs:66-70` | `at.rs:703` (names once) | n | - | covered |
| NR-11 | §18.23.3 attributes per entry match GETATTR; unsupported omitted; set-only gives INVAL | MUST | S | A | `at.rs:350-360` | ATTR, LK (READDIR vs GETATTR for 40 attributes) | n | K6 | covered |
| NR-12 | §18.23.3 "On success, the current filehandle retains its value"; EOF flag exact | unkeyed | S | A | `at.rs:396-397` | EOF: `at.rs:703`, PAG; current fh: none | n | - | covered (eof); gap (current fh) |
| NR-13 | §18.23.3 pseudo-root READDIR lists `v000` (cookie 3, verifier 0), EOF after | unkeyed | S | A | `at.rs:391-395` | none | n | K3 | covered (`volume/namespace_gaps.rs`) |
| NR-14 | §15.2 READDIR NOTDIR on a non-directory | MUST | S | A | `enumerate` `parent.directory()` ENOTDIR | none | n | K5 | covered (`volume/namespace_gaps.rs`) |
| NR-15 | §18.23.3 entry failure: NOENT/XDEV/DELAY from an entry (race with an external change, an in-export mount point, a full handle table) fails the whole READDIR; NOENT and XDEV are not in the §15.2 READDIR list | MUST | S | A | `at.rs:350-360` | none | y | K3 | covered: `nfs/tests/volume/faults.rs::nf_an_unreadable_entry_fails_the_whole_readdir_with_a_listed_status` (IO, fault point `readdir-entry`) and the same test, extended with the NOENT and XDEV plans. FIXED: an entry that vanished (ENOENT) is left out of the reply, since §18.23.3 returns "a list of directory entries" and the entry is no longer one (the red test asked for a listed error, which a removal racing the listing does not warrant: the directory without the entry is a valid reply); a mount crossing (XDEV) is refused ACCESS exactly as LOOKUP and REMOVE refuse it (`Volume::not_across_mounts`), the fault path no longer bypasses that mapping |
| NR-20 | §18.24.3 READLINK returns the stored link data uninterpreted | unkeyed | S | A | `vol.rs:616-622` | `suite.md` "creating and renaming special files" (exact absolute link text) | n | - | covered |
| NR-21 | §18.24.4 non-symlink: "should return NFS4ERR_WRONG_TYPE" | SHOULD | S | A | `vol.rs:617-619` returns INVAL for files and directories; `self.node()` returns ROFS (30) for the pseudo-root | none | y | K5 | covered: crates/glidenfs/src/nfs/tests/volume/handles.rs::readlink_of_a_non_symlink_is_wrong_type (NB-8 fixed; pseudo-root also WRONG_TYPE) |
| NR-22 | §18.24.3 READLINK retains the current fh | unkeyed | S | A | `vol.rs:616-622` | none | n | - | covered (`volume/namespace_gaps.rs`) |
| NR-30 | §18.1.3 "supported and access MUST NOT contain more values than ... the request ... access MUST NOT contain more than supported" | MUST | S | A | `acc.rs:25-62` returns `[supported, granted]` with `granted subset of supported` by construction | `acc.rs:79-103` (file, modes 0..0o600); directory, pseudo, FIFO, device untested | n | K7 | covered (file); gap (directory) |
| NR-31 | §18.1.3 EXECUTE "MUST check only execute permissions, not read"; "MUST NOT reply with ACCESS4_EXECUTE ... unless at least one execute permission bit is set"; READ "MUST NOT also examine execute" | MUST | S | A | `acc.rs:41-52` kernel `access(X_OK/R_OK, EACCESS)` | `acc.rs:79-103` never requests EXECUTE; ARCHITECTURE.md "What ACCESS reports" says execute-only files "need separate work" | y | K7 | covered: `crates/glidenfs/src/nfs/tests/volume/attrs.rs::at_access_execute_follows_only_the_mode_execute_bits` (§18.1.3: no execute bit means no ACCESS4_EXECUTE, read never implies it) |
| NR-32 | §18.1 undefined access bits: INVAL (§15.2 ACCESS list) | MUST | S | A | `acc.rs:17-19` | `acc.rs:102` (`access(64) == INVAL`) | n | K7 | covered |
| NR-33 | §18.1.4 DELETE on a non-directory: "supported ... DELETE value set to 0" | MUST | S | A | `acc.rs:12`, `:34` (FILE has no DELETE) | none | n | K7 | covered (`volume/namespace_gaps.rs`) |
| NR-34 | §18.1.3 ACCESS answers for "a user, as identified by the credentials in the RPC request"; GlideNFS asks the kernel as that user | MUST | S | A | `acc.rs:36-48` | `acc.rs:79-103`; documented | y | - | covered: real file owners (supersedes the 12-20 single-identity decision): the kernel answers ACCESS as the user the request names (ARCHITECTURE.md "Real file owners"); `verify/owners/sweep.py` asks as the owner and as a stranger on a file and a directory (run as root by `verify/owners/gate.sh`, not by the main check) |
| NR-35 | §18.1.4 ACCESS follows the object across rename; append-only denies MODIFY and DELETE | unkeyed | S | A | `acc.rs:53-60`, procfs path | `acc.rs:79-103` (rename); append-only: none | y | K7 | covered (rename); gap (append-only); independent (lin2c): `crates/glidenfs/src/nfs/tests/independent_c.rs::nr_35_access_on_an_append_only_file_offers_neither_modify_nor_delete` (ext4 + chattr +a; MODIFY/DELETE refused); EXTEND offered but append refused: RED, branch tests/lin2c-red |
| NR-36 | §18.1.3 ACCESS on the pseudo-root | unkeyed | S | A | `acc.rs:20-22` | none | n | K7 | covered (`volume/namespace_gaps.rs`) |

### 2.6 VERIFY and NVERIFY (NV)

| id | RFC and quote | kw | party | D | production path | existing check | Cmp | proof | status |
|---|---|---|---|---|---|---|---|---|---|
| NV-01 | §18.31 / §18.15.3 "If all the attributes match, then the error NFS4ERR_SAME MUST be returned" (NVERIFY); VERIFY gives NOT_SAME on a difference, OK on equality | MUST | S | A | `at.rs:203-228` | `conformance.rs:180-181`; SPC compounds table (VERIFY/NVERIFY of type and mode) | y | K6 | covered |
| NV-02 | §18.15.3 current fh retains its value | unkeyed | S | A | `at.rs:203-228` | SPC compounds ("OK and original handle") | n | - | covered |
| NV-03 | §18.15.4 "rdattr_error or any set-only attribute ... NFS4ERR_INVAL" | MUST | S | A | `at.rs:210-212` | SPC compounds (rdattr_error, time_access_set give INVAL) | y | K6 | covered |
| NV-04 | §18.15.4 unsupported RECOMMENDED attribute gives ATTRNOTSUPP | MUST | S | A | `at.rs:213-215`, `equal` default `at.rs:196` | SPC compounds (mimetype); ATTR | y | K6 | covered |
| NV-05 | §6.2.4 undefined mode bits give INVAL even after an earlier mismatch; attrlist consumed exactly (BADXDR if short or long) | MUST | S | A | `at.rs:164-200` | `at.rs:414-422`; SPC modes | y | - | covered |
| NV-06 | §3.3.7 padding words in the bitmap ignored, extra set bits give ATTRNOTSUPP | MUST | S | A | `at.rs:128-132` | `at.rs:555-575`; ATTR | y | K6 | covered |
| NV-07 | every comparable attribute type is compared by value (`equal` arms: bool, word, quad, fsid, filehandle, owner strings, times, bitmaps) | MUST | S | A | `at.rs:164-200` | only types, modes and rawdev (DEV) are driven on the wire; unit `at.rs:414` covers type and mode | y | K6 | covered: `crates/glidenfs/src/nfs/tests/volume/attrs.rs::at_verify_and_nverify_compare_every_fixed_size_attribute_by_value` (value one bit away: VERIFY NOT_SAME, NVERIFY OK; same value the reverse); independent (lin2c): `crates/glidenfs/src/nfs/tests/independent_c.rs::nv_07_08_verify_and_nverify_compare_every_attribute_value_byte_for_byte` |
| NV-08 | §5.9 owner strings in VERIFY: GlideNFS compares the raw bytes with its decimal id; `user@domain` never matches and is never BADOWNER | MAY | S | A | `at.rs:187-188` | OWN (numeric) | y | - | covered for the decimal-id form: `crates/glidenfs/src/nfs/tests/volume/attrs.rs::at_verify_of_owner_compares_the_owner_string`; the user@domain form is not compared because the server has no name mapping (it reports ids as decimal strings, §5.9); independent (lin2c): `crates/glidenfs/src/nfs/tests/independent_c.rs::nv_07_08_verify_and_nverify_compare_every_attribute_value_byte_for_byte` |

### 2.7 Names, errors and namespace-wide rules (NN)

| id | RFC and quote | kw | party | D | production path | existing check | Cmp | proof | status |
|---|---|---|---|---|---|---|---|---|---|
| NN-01 | §14.4 FSCHARSET_CAP4_ALLOWS_ONLY_UTF8 "SHOULD always be set to one"; CONTAINS_NON_UTF8 tells the client the fs holds non-UTF-8 | SHOULD | S | A | attribute 76 not supported (`at.rs:149-156`) while names are byte-preserved (NL-04) | none | y | - | covered: crates/glidenfs/src/nfs/tests/volume/handles.rs::non_utf8_names_round_trip_and_fs_charset_cap_declares_them (fs_charset_cap bit CONTAINS_NON_UTF8 advertised; D-1 fixed) |
| NN-02 | §14.1-14.3 stringprep profiles (cs, cis, mixed) | MUST | S | I | server does no prep, no normalization, no case folding (`case_insensitive` unadvertised) | - | n | - | covered (I) |
| NN-03 | §14.5 BADCHAR for valid UTF-8 the fs cannot hold | SHOULD | S | I | every valid UTF-8 byte string except NUL and `/` is stored; BADCHAR is never returned | `utf8.rs` accepts U+FFFE by policy (protocol.md) | n | K2 | covered (I) |
| NN-04 | §15.2 every status a GlideNFS operation returns is in that operation's error list | MUST | S | A | `vol.rs:58-84` (total errno map, default IO) | none generic. Known outside their lists: LOOKUP/REMOVE/READDIR XDEV (NB-9), READDIR NOENT (NN-15), READLINK ROFS (NB-8), CREATE/SETATTR ACCESS for directory modes is listed | y | K5 | covered: `crates/glidenfs/src/nfs/tests/volume/rows.rs::rows_every_status_a_namespace_operation_returns_is_in_its_15_2_row` (14 operations, 8 filehandle states, well-formed and hostile arguments, saved handle set and unset; the RFC §15.2 rows are copied into the test) |
| NN-05 | §15.1.2.4 MOVED, §15.1.2.2 FHEXPIRED | MUST | S | I | no fs migration; FHEXPIRED see NF-13 | canonical TI-07 | n | - | covered (I) |
| NN-06 | §18.4.3/§18.9.3/§18.25.3/§18.26.3 directory delegations and notifications | MUST | S | I | no `GET_DIR_DELEGATION` (NC-12) | - | n | - | covered (NC-12): no delegation is granted, so no notification follows; wire test properties/optional.rs::directory_delegations_are_not_supported |

## 3. Suspected bugs, ranked

No data-loss or tenant-isolation bug was found by reading. The two security
properties of this lane that matter most (NL-25 LOOKUPP/`..` confinement, NL-27
symlink confinement) are implemented with the right primitives
(`openat2` BENEATH/NOFOLLOW/NO_MAGICLINKS/NO_XDEV, descent-verified parents
`cache.rs:357-380`) but have **no test for the adversarial case**; they are rows
of status gap, listed first in batch B4. Remaining findings are protocol
violations, ranked by how firmly the RFC speaks.

**NB-1 FIXED (test lookup_and_link_on_a_non_directory_current_handle; LOOKUP and LINK) (protocol, MUST) LOOKUP on a symlink handle returns NOTDIR, not SYMLINK.**
Code: `vol.rs:498-507` `child()` calls `open_child` which calls
`openat2(dirfd = parent.file ...)` (`vol.rs:394-403`); the parent descriptor of a
symlink handle is an `O_PATH|O_NOFOLLOW` fd to the link, so the kernel returns
ENOTDIR and `vol.rs:70` maps it to 20. `parent()` (`vol.rs:515-517`) does check
for a symlink; `child()` does not. Rule: §18.13.4 "If the current filehandle
supplied is not a directory but a symbolic link, the error NFS4ERR_SYMLINK is
returned". Test: CREATE symlink `l` in a directory, GETFH; new COMPOUND
PUTFH(l), LOOKUP("x"). Expected status 10029 (SYMLINK) and nothing else
executed; same with PUTFH(regular file) expecting 20 (NOTDIR). Linux: SYMLINK.
Same defect class applies to LINK (SYMLINK in its §15.2 list) when the current
handle is a symlink, and to SECINFO.

**NB-4 (protocol SHOULD, availability) Any directory mutation ends every
READDIR in progress.** Code: the verifier is `dir.change()` (`at.rs:333-344`);
that counter advances on every CREATE, REMOVE, RENAME, LINK, OPEN-create and also
on SETATTR of the directory itself (`vol.rs:140-148`, `:150-170`). §18.23.3-4
"Ideally, the cookie value SHOULD NOT change if the directory is modified";
"SHOULD make every effort to avoid this condition". With a steady writer the Linux
client's restart-from-cookie-0 loop may never reach EOF. Test: directory of
10 000 names, reader pages with maxcount 4096, a second client creates one
unrelated file every 10 ms; expected (RFC-derived): continuing with the first
page's cookieverf after one unrelated CREATE does not return NOT_SAME, and the
listing completes with every pre-existing name exactly once; observed today:
NOT_SAME after the first mutation. Needs a Linux-client capture to confirm the
restart loop.

**NB-2 (protocol SHOULD, consistency) `fh_expire_type` claims VOLATILE_ANY but
GlideNFS behaves as persistent and breaks the volatile rules.** Code: `at.rs:261`
returns 2 for every object. §4.2.3 then says the server "should deny a RENAME or
REMOVE that would affect an OPEN file" and "deny all RENAME or REMOVE requests
during the grace period" (NF-14); GlideNFS allows both (`vol.rs:639-662`,
`ns.rs:402-478`). It also never returns FHEXPIRED (canonical SB-T7; STALE is
returned after a default-export restart because the key is random,
`vol.rs:274-276`). Test A: GETATTR fh_expire_type, OPEN a file, RENAME it from a
second client; expected per the advertised type: FILE_OPEN (or advertise
FH4_PERSISTENT = 0 in recovery mode, where ids are stable `rec.rs:48-62`);
observed OK. Test B: default export, restart, PUTFH(old child handle); expected
FHEXPIRED (10014) because the object may still exist; observed STALE.
Recommendation: advertise PERSISTENT for recovery exports and keep VOLATILE_ANY
(with FHEXPIRED) for default exports; decide with the isolation/restart lane.

**NB-3 (protocol, SHOULD/MUST for LINK semantics) LINK of a symlink, FIFO or
socket returns NOTSUPP.** Code: `ns.rs:488-490`. NOTSUPP (§15.1.1.5) means the
operation is unsupported, while `link_support` is TRUE (`at.rs:263`) and §18.9
forbids only directories. FIFOs and sockets could be linked through the same
`/proc/self/fd` path (the link source is not a symlink), symlinks could use
`AT_EMPTY_PATH` or a parent-relative `linkat` with NOFOLLOW. Test: PUTFH(FIFO),
SAVEFH, PUTFH(dir), LINK("p2"); expected OK, then GETATTR numlinks 2 on both
names and equal handles; observed 10004. Same with a socket and a symlink.

**NB-5 (protocol) CREATE and OPEN reject time_access_set / time_modify_set with
INVAL although they are advertised and writable.** Code: `ns.rs:121-127`.
§18.4.3: createattrs "may include any writable attribute valid for the object
type". Test: CREATE directory with createattrs {time_modify_set = client time T};
expected OK with bit 54 in attrset and GETATTR time_modify == T; observed INVAL.
Alternative if the refusal is intended: stop listing 48 and 54 in
supported_attrs for CREATE/OPEN and return ATTRNOTSUPP, which §18.30.4 prefers
for unsupported attributes.

**NB-6 (protocol, low) READDIR is stricter and less forgiving than the RFC.**
(a) cookie 0 with a nonzero cookieverf returns BAD_COOKIE (`at.rs:337-339`); the
RFC says the verifier "should be set to 0", never requiring rejection. Expected:
OK. (b) A failure to read one entry's attributes aborts the whole READDIR
(`at.rs:350-360`) and rdattr_error is always 0 (`at.rs:264`); with rdattr_error
requested the RFC lets the server report the error in that entry. Test (b):
guest mounts tmpfs on directory `m` inside the export (privileged guest), READDIR
with {rdattr_error, type}; expected OK with entry `m` carrying rdattr_error (or
its attributes); observed XDEV for the whole call, and `m` unlistable. Needs
Linux comparison.

**NB-7 (protocol SHOULD, low) SETATTR owner equal to the current owner is PERM
on a file not owned by the server euid.** Code: `ns.rs:77-90`. §18.30.4 "the
server SHOULD allow the operation to succeed if the current owner of the object
matches the value specified". Test (OWN fixture): file owned 1111:37;
SETATTR owner="1111"; expected OK, attrset has bit 36, no change; observed PERM.

**NB-8 (protocol SHOULD, low) READLINK error mapping.** Code: `vol.rs:616-622`
returns INVAL for a regular file or directory and, through `self.node()`
(`vol.rs:488-492`), ROFS (30) for the pseudo-root; ROFS is not in the §15.2
READLINK list. §18.24.4 "should return NFS4ERR_WRONG_TYPE". Test: PUTFH(file),
READLINK expects 10083; PUTROOTFH READLINK expects 10083 (or 22), observed 22
and 30.

**NB-9 (protocol, low; fail-closed by design) An in-export mount point is XDEV.**
`RESOLVE` includes NO_XDEV (`vol.rs:41-44`), so LOOKUP/REMOVE/READDIR over a
child that is a mount point return XDEV (18), not in the §15.2 lists for LOOKUP,
REMOVE or READDIR, while §18.13.4 says LOOKUP crosses mount points. Decide
whether an export may contain mounts; if not, return a listed error (NOENT or
ACCESS) and say so in ARCHITECTURE.md.

**NB-10 (protocol, low) Directory modes without owner r-x are refused with
ACCESS.** Code: `ns.rs:12-17`, used by CREATE (`:347`) and SETATTR (`:236-240`)
for startup scan reasons. A client `mkdir -m 0` or `chmod 0300 dir` by the owner
is a legal request; expected OK with the mode applied (or PERM with a specific
rule); observed ACCESS. Same error class as other server-policy refusals; list
under ARCHITECTURE.md if kept.

Decision for team-lead **D-1** (NL-04, NN-01): names are bytes, validity is not
checked, and `fs_charset_cap` is not advertised, which tells a client nothing.
Options: (1) enforce UTF-8 and return INVAL (RFC-conformant, breaks existing
non-UTF-8 files on ext4); (2) keep bytes and advertise
FSCHARSET_CAP4_CONTAINS_NON_UTF8 (attribute 76 = 1, §14.4) so the departure is
visible to clients and to the audit. Recommendation: (2); it is one attribute
and turns an undeclared departure into a declared capability.

Also worth a look, not ranked: NA-14b (the `change` seed is the filesystem
ctime in nanoseconds; a clock step backwards after restart or eviction could
repeat a previously published value), NC-40 (post-effect failures), NA-22
(hard-coded maxlink/maxread/maxwrite not tied to the filesystem or channel).

## 4. Proposed kernels and batches

Kernel candidates (pure function from state and event; production and the model
call the same function):

- **K1 compound filehandle kernel**: `(current, saved, stateid, event) -> (current', saved', stateid', status)` for PUTFH, PUTROOTFH, PUTPUBFH, LOOKUP, LOOKUPP, SAVEFH, RESTOREFH, SECINFO(_NO_NAME), CREATE, GETFH, plus the "needs current/saved" table per operation. Proves NF-02, 05, 16, 21-25, 29 and ST-S19 together; replaces `Option<Handle>` flags spread over `vol.rs:482-541`.
- **K2 name-class kernel**: `bytes -> Ok | Inval | BadName | NameTooLong` (and UTF-8 policy), used by `component()` for LOOKUP/CREATE/REMOVE/RENAME/LINK/SECINFO. Proves NL-03..07, NC-35.
- **K3 READDIR page kernel**: `(cookie, cookieverf, dir_change, max, entry sizes) -> Page | BadCookie | NotSame | TooSmall` and a liveness lemma (finite mutations imply the listing terminates) for NB-4.
- **K4 LOOKUPP kernel**: `(dir identity, is_root, kernel-parent key, pinned set, catalog parent) -> Parent(h) | Pseudo | Noent | Stale | Delay` with the invariant "result is inside the export".
- **K5 error-set kernel**: Errno to nfsstat map (`vol.rs:58-84`) filtered per operation by the §15.2 table (generated from the RFC), proving NN-04 and giving every row above a legal status.
- **K6 attribute-direction kernel**: bit to {required, get-only, set-only, read-write, unsupported} per operation (GETATTR, READDIR, SETATTR, CREATE, OPEN, VERIFY, NVERIFY), generated from RFC Tables 4 and 5; replaces the hand-written lists at `ns.rs:151-176`, `at.rs:95`.
- **K7 ACCESS kernel**: `(kind, requested, os_read/os_write/os_exec, append_only) -> (supported, access)` with the subset lemmas of §18.1.3.
- **K8 change kernel**: `(seed, mutations, evictions, restart) -> change` strictly increasing per object (NA-14, NC-04).
- **K9 rename kernel**: `(src kind, dst kind, dst empty, same inode) -> Rename | NoOp | Exist` (NC-31, NC-33, NC-37).

Batches that share one fixture or one recording:

- **B1 error and no-filehandle sweep** (one generated COMPOUND per operation, from K1 and K5 tables): NF-16, NF-07, NC-01, NC-13, NC-53, NR-08, NR-14, NR-22, NN-04, NC-12. Single session, no guest state beyond one file, one directory, one symlink, one FIFO.
- **B2 current filehandle and stateid** (one OPEN fixture, two clients): NF-02, NF-09, NF-21, NF-22, NF-25, NF-27, NC-51; shares with state lane ST-S15..ST-S19 and the open "OPEN A, SAVEFH, OPEN B, RESTOREFH, READ" case in protocol.md.
- **B3 name vectors** (one table applied to LOOKUP, CREATE, REMOVE, RENAME, LINK, SECINFO): NL-03..07, NC-35, NL-04/NN-01 (decision D-1), reuses `utf8.rs` and pynfs RNM6-11.
- **B4 escape and confinement guest recording** (privileged guest, existing `moves.rs` fixture): NL-25 (move a directory out of the export with a held handle, then LOOKUPP/GETATTR), NL-27 (planted and swapped symlinks, every operation), NL-08, NB-9 and NB-6(b) (tmpfs mount inside the export), NL-28 (runtime hard-link confinement). Highest security value.
- **B5 READDIR with a mutating peer and Linux client**: NR-03, NR-05, NR-06/NB-4, NR-09, NR-13, NR-15, NA-18/NB-6; reuses `pagination/mutation.rs`.
- **B6 attribute table sweep** generated from RFC Tables 4 and 5: NA-01, NA-07, NA-22, NA-27, NV-07, NV-08, NC-10; each of the 76 ids by GETATTR, SETATTR, CREATE, VERIFY, NVERIFY with an expected status derived from the table.
- **B7 restart and expiry**: NF-11, NF-13/NF-14/NB-2, NA-14b; shares `restart.py` with the isolation lane's SB-T7/B6.
- **B8 ACCESS matrix**: NR-30, NR-31, NR-33, NR-35, NR-36 (object type by mode by requested bit, as a non-root and as root identity).
- **B9 special-object namespace**: NB-3 (LINK of FIFO, socket, symlink), NB-8 (READLINK on every type), NB-10, NC-26, NC-37; one guest with every object type, reusing `special.rs`.

## Lead decisions (2026-12-20)

- **D-1** (names stored as bytes, no UTF-8 check): accept the recommendation. Advertise `fs_charset_cap` with FSCHARSET_CAP4_CONTAINS_NON_UTF8 so the departure is declared, and test that the attribute is returned and that a non-UTF-8 name round-trips byte-exact.
- **NB-2** (`fh_expire_type` says FH4_VOLATILE_ANY, handles behave as persistent): advertise what is true. Establish from the code and the restart tests which expiry the handles actually have in default and restart mode. Then either advertise that value, or implement FHEXPIRED; prefer the advertisement unless volatility is needed.
- **Priority:** the adversarial escape tests (LOOKUPP or `..` after a directory is moved out of the export; a planted or swapped symlink) come before the other gaps. The primitives look right, but security claims need the attack test.

## Lead decisions (2026-12-20, lane namespace-2)

1. CONTAINMENT: no filehandle reaches an object outside its export root. A held handle whose directory the host moved out of the export is NFS4ERR_STALE at PUTFH (the object is no longer in the export; RFC 8881 §4.2.2 / §15.1.6.2). Done, see fix log.
2. Default-export FHEXPIRED: keep STALE (recommendation accepted).
3. LINK of a symlink: keep NOTSUPP, documented as unsupported (no CAP_DAC_READ_SEARCH; do not widen authority).
4. NB-5, NB-6(b), NB-9, NB-10, then every remaining `gap` row: independent dispatcher tests from the RFC, table-generated where possible; failures become new bugs fixed test-first; real-client rows go to needs-recording.
5. `cargo fmt --check` on nfs/tests.rs is checked against origin/main first.

## Fix log (lane namespace)

- Escape tests (`volume.rs` tests `lookupp_after_directory_leaves_the_export_never_reaches_outside`, `lookupp_of_a_directory_moved_to_the_exports_parent_is_refused`, `symlink_handles_never_traverse_or_mutate_their_target`, `crates/glidenfs/src/nfs/tests/volume/escape.rs::ti_22_a_directory_swapped_for_a_symlink_is_a_symlink_not_its_target`, `open_through_a_planted_symlink_is_refused`): all GREEN on unfixed code. NL-25 and NL-27 now have the adversarial test. Observation, not a fix: a handle held for a directory the host moves out of the export still serves LOOKUP of that directory's own children (it is a descriptor-backed capability); LOOKUPP from it is refused. Hard links across exports are not creatable through NFS; a host-side link is an ordinary in-export inode.
- NB-1: fixed for LOOKUP and LINK (`Node::directory_or`).
- NB-2 FIXED by advertisement: `fh_expire_type` is FH4_PERSISTENT (0) on a recovery export (ids reproduced after restart, `rec.rs`) and FH4_VOLATILE_ANY (2) on a default export (random identity key per boot, cache eviction). Test `fh_expire_type_describes_the_handles_the_export_really_gives` (default export asserts 2; the persistent value is asserted on the pure `attrs::fh_expire_type`, because a recovery export needs ext4 and is exercised by the restart recordings). Open design question: a default-export handle that no longer resolves still returns STALE where §4.2.3 says FHEXPIRED when removal is not definitive; returning FHEXPIRED needs a boot tag inside the 16-byte id. Recommendation: leave it; the advertisement is now honest and Linux clients treat both errors as recoverable. The RENAME/REMOVE-of-open-file denial (NF-14) applies only to volatile handles that can expire while open; default-export handles do not expire while the server instance lives, so no denial is added.
- D-1 DONE: attribute 76 `fs_charset_cap` = FSCHARSET_CAP4_CONTAINS_NON_UTF8 (1) is supported, returned by GETATTR/READDIR and comparable in VERIFY/NVERIFY. Test `non_utf8_names_round_trip_and_fs_charset_cap_declares_them` (RED before: attribute absent).
- NB-4 FIXED (continuation, not the verifier): the verifier is still the directory `change`, but a READDIR whose verifier is stale is accepted when its cookie is the one this server last issued for the directory (the `Checkpoint`). The scan re-finds the last returned name (`Checkpoint::last`), renumbers cookies after it and returns every following entry once; a vanished anchor or any other cookie is NFS4ERR_NOT_SAME. Tests `readdir_continuation_survives_an_unrelated_mutation` (RED before: NOT_SAME after the first REMOVE) and `crates/glidenfs/src/nfs/tests/volume/handles.rs::readdir_continuation_survives_the_removal_of_returned_entries`. Limits: only the last issued cookie survives (a client resuming from an older cookie after a mutation gets NOT_SAME as before); an insert before the anchor in listing order does not break it (renumbered); renamed-in or re-created names may be seen again (they are new entries). Not covered: a Linux-client capture of the restart loop; SETATTR on the directory is now harmless for the same reason.
- NB-7 SUPERSEDED (12-22, real file owners): the kernel decides; see NA-10.
- NB-8 FIXED: READLINK on a regular file, directory or the pseudo-root returns WRONG_TYPE (10083). Test `readlink_of_a_non_symlink_is_wrong_type` (RED before).
- NB-6(a) REFUTED as a bug: §18.23.3 says the verifier "should be set to 0" for cookie 0; it does not require the server to accept a nonzero value, and the existing test `readdir_distinguishes_stale_verifiers_and_invalid_cookies` pins BAD_COOKIE. Left as is. NB-6(b) (rdattr_error) open.
- Not done in this pass: NB-3 (LINK of FIFO/socket/symlink), NB-5 (time_*_set on CREATE/OPEN), NB-9, NB-10, NB-6(b) and the uncovered gap rows.
- NB-3 FIXED for FIFOs, sockets and device nodes (LINK source may be anything but a directory; `linkat` through the pinned descriptor). Test `link_of_a_fifo_makes_a_second_name_for_the_same_object` (RED before: NOTSUPP). LINK of a symlink stays NOTSUPP: `linkat` through `/proc/self/fd` follows the link, and `AT_EMPTY_PATH` needs CAP_DAC_READ_SEARCH. Open design question: grant that capability to the server, or document symlink LINK as unsupported (`link_support` stays TRUE). Recommendation: document; hard links to symlinks are rare and a capability widens the server's authority.

## Fix log (lane namespace-2)

- CONTAINMENT FIXED (test `a_held_handle_whose_directory_left_the_export_is_stale`, RED before: PUTFH of a moved-out directory and file succeeded; GREEN after; a directory moved within the export keeps working). Mechanism: `Volume::contained` runs where a wire handle is resolved (`Volume::lookup`, pinned hit): the object's live path (`/proc/self/fd/N` readlink, the kernel's current dentry chain) must lie strictly under the export root's live path, else STALE; paths that fill the 4 KiB buffer fail closed. Handles found by `resolve` descend from the root and need no check; unlinked-but-open objects keep their last path. Chosen over RESOLVE_BENEATH re-open (needs a path or a root-relative walk, strictly more syscalls) and over mount/inode ancestry (a rename inside one filesystem changes neither). Residual: a rename between PUTFH and a later operation in the same COMPOUND is not re-checked (the descriptor-backed window is one compound). A file with two hard links whose resolved name moved out while another link stays inside is refused until re-resolved by its catalog route; a rare false STALE, never a false accept. Cost (E2B, release, n=30 batches x 20k, `containment_cost`): PUTFH of a pinned handle p50 36 ns -> 1865 ns, p95 39 -> 2032 ns (two procfs readlinks), against 852 ns p50 for one openat2 and paid once per COMPOUND, not per operation; the ancestry of a handle is only provable by the kernel's dentry chain at the moment of use.
- NB-5 FIXED: CREATE and OPEN createattrs accept time_access_set / time_modify_set and apply them (`create_applies_client_set_times`, `open_create_applies_client_set_times`; RED before: INVAL). Reading: §18.4.3 "any writable attribute" and Table 5 (W) over the descriptive "SETATTR use only" in §5.8.2.38/44, which the table and §18.16.3 contradict; only mode_set_masked stays SETATTR-only. The unit test `settime_requires_valid_client_nanoseconds_and_setattr` asserted the old rejection (the code's choice) and now asserts acceptance.
- NB-6(b) FIXED: a per-entry failure in READDIR is reported in rdattr_error when requested (entry carries only that attribute), and fails the call otherwise (`readdir_reports_a_failed_entry_in_rdattr_error_only_when_asked`, a real mount: `/dev/shm` under an export of `/dev`, no privilege needed). NB-6(a) stays refuted.
- NB-9 DECIDED: an export never crosses a mount point; LOOKUP/REMOVE/OPEN of a mount point is ACCESS (listed for all three; XDEV is not), documented in ARCHITECTURE.md (`a_mount_point_in_the_export_is_refused_with_a_listed_status`).
- NB-10 CLOSED (12-22, real file owners): a directory mode without owner r-x is applied; the server's scans override it.
- NB-3 symlink: LINK of a symlink stays NOTSUPP, documented (`link_of_a_symlink_is_not_supported_and_makes_no_name`).
- NEW BUG FIXED (NC-26): LINK of an object whose last name is gone returned NOENT; now STALE (§15.1.2.7). Test `link_of_an_unlinked_object_is_stale`, RED before.
- NEW BUG FIXED (NF-27): RESTOREFH of a saved handle whose object was removed (detached, not held by an OPEN) returned OK and served attributes of a dead object; now STALE, which is in RESTOREFH's §15.2 list. Test `a_removed_object_is_stale_for_a_fresh_and_a_saved_filehandle`, RED before.
- Table-generated: `component_name_validity_table_holds_for_every_name_operation` (empty INVAL, `.` `..` `/` NUL BADNAME, 256 bytes NAMETOOLONG, for LOOKUP, REMOVE, SECINFO, CREATE, RENAME old and new, LINK). Invalid UTF-8 stays accepted as bytes per D-1 (declared via attribute 76), so §14.5's INVAL is a declared departure, not tested as an error. `attribute_table_against_getattr_setattr_verify_and_nverify` (ids 0..80 against RFC Table 4/5 access columns and the server's supported_attrs). A write-only id in GETATTR is INVAL here; the RFC does not say whether GETATTR fails or omits it, so both are accepted.
- Needs-recording (no privilege or real client in this sandbox): NA-23, NA-27 (pseudo attributes, no RFC value to derive), NA-22 (claimed limits vs backing fs), NA-14b, NL-10 ACCESS on a search-denied directory (needs a non-root identity per run), NF-09, NF-11/NF-12 (restart, collision), NC-40, NR-30/31/34/35 beyond the subset lemma (execute and append-only need an identity matrix), NV-08, NA-03, NA-29, NC-12/NN-06 (GET_DIR_DELEGATION only asserted to fail), NN-04 (needs the per-operation error table K5), NL-25 at a mount boundary.
