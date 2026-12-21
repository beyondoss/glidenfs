//! Stateid and OPEN result rows of `verify/audit/state.md` through COMPOUND
//! (RFC 8881 §8.2, §18.2, §18.16). Every expectation is quoted from RFC 8881
//! at the test; the server's behaviour was not consulted.
use super::namespace::{named, raw};
use super::*;
use crate::status::{BAD_STATE, BAD_XDR, DENIED, INVAL, OLD_STATEID};
use std::{collections::HashSet, path::Path};

/// RFC 8881 §18.16.1: OPEN4_SHARE_ACCESS_READ and _BOTH.
pub(super) const ACCESS_READ: u32 = 1;
pub(super) const ACCESS_BOTH: u32 = 3;
/// OPEN4_NOCREATE, CLAIM_NULL (the name follows).
pub(super) const NOCREATE_NULL: &[u32] = &[0, 0];
/// OPEN4_CREATE, GUARDED4, no attributes, CLAIM_NULL (the name follows).
pub(super) const CREATE_NULL: &[u32] = &[1, 1, 0, 0, 0];
/// RFC 8881 §3.1: NFS4_OPAQUE_LIMIT.
const OPAQUE_LIMIT: usize = 1024;

/// Two files, `item` and `elsewhere`.
fn files(f: &Fixture) -> Result<()> {
    fs::write(f.root.join("item"), b"keep")?;
    fs::write(f.root.join("elsewhere"), b"other")?;
    Ok(())
}

/// The "other" field of a stateid.
fn other(id: Stateid) -> [u32; 3] {
    [id[1], id[2], id[3]]
}

/// OPEN of `item` by `owner`, BOTH access; the stateid.
fn open_item(f: &Fixture, p: &mut Peer, owner: &[u8]) -> Result<Stateid> {
    let reply = f.at(p, Place::Child(b"item"), &open_fh(ACCESS_BOTH, 0, owner)?)?;
    assert_eq!(reply.status, 0, "OPEN");
    reply.stateid()
}

/// LOCK of `[0, len)` by a new lock-owner; the stateid.
fn lock_item(f: &Fixture, p: &mut Peer, open: Stateid, owner: &[u8], len: u64) -> Result<Stateid> {
    let lock = lock_new(open, owner, WRITE_LT, 0, 0, len)?;
    let reply = f.at(p, Place::Child(b"item"), &lock)?;
    assert_eq!(reply.status, 0, "LOCK");
    reply.stateid()
}

// 8.2.4: "An 'other' value must never be reused for a different purpose
// (i.e., different filehandle, owner, or type of locks) within the context of
// a single client ID." Every OPEN by a distinct open-owner and every LOCK by a
// distinct lock-owner is a distinct purpose; each is freed again (CLOSE,
// LOCKU + FREE_STATEID) before the next, so a server that recycles freed
// values would repeat one. No two stateids ever issued may share an "other".
#[test]
fn st_f17_a_freed_other_is_never_issued_again_for_another_purpose() -> Result<()> {
    const ROUNDS: u32 = 1500;
    let f = Fixture::new()?;
    files(&f)?;
    let mut p = f.caller(true)?;
    let mut seen: HashSet<[u32; 3]> = HashSet::new();
    for round in 0..ROUNDS {
        let open = open_item(&f, &mut p, format!("owner-{round}").as_bytes())?;
        assert!(
            seen.insert(other(open)),
            "open other reused in round {round}"
        );
        let held = lock_item(&f, &mut p, open, format!("lock-{round}").as_bytes(), 1)?;
        assert!(
            seen.insert(other(held)),
            "lock other reused in round {round}"
        );
        let freed = f.at(&mut p, Place::Child(b"item"), &unlock(held, 1))?;
        assert_eq!(freed.status, 0, "LOCKU");
        let free = f.at(
            &mut p,
            Place::Child(b"item"),
            &free_stateid(freed.stateid()?),
        )?;
        assert_eq!(free.status, 0, "FREE_STATEID");
        let closed = f.at(&mut p, Place::Child(b"item"), &close(open))?;
        assert_eq!(closed.status, 0, "CLOSE");
    }
    Ok(())
}

// 18.2.3: "The server MAY free all outstanding locks on CLOSE, but some
// servers may not support the CLOSE of a file that still has byte-range locks
// held. The server MUST return failure if any locks would exist after the
// CLOSE." Both outcomes are legal; what is fixed is that a successful CLOSE
// leaves no lock behind (another client can lock the range) and a failed
// CLOSE leaves the lock in place (the other client is DENIED).
#[test]
fn st_c05_close_either_frees_the_locks_or_fails() -> Result<()> {
    let f = Fixture::new()?;
    files(&f)?;
    let (mut a, mut b) = (f.caller(true)?, f.caller(true)?);
    let open = open_item(&f, &mut a, b"o")?;
    lock_item(&f, &mut a, open, b"holder", 5)?;
    let closed = f.at(&mut a, Place::Child(b"item"), &close(open))?.status;
    let theirs = open_item(&f, &mut b, b"p")?;
    let lock = lock_new(theirs, b"theirs", WRITE_LT, 0, 0, 5)?;
    let other = f.at(&mut b, Place::Child(b"item"), &lock)?.status;
    if closed == 0 {
        assert_eq!(other, 0, "CLOSE succeeded, so no lock may exist after it");
    } else {
        assert_eq!(
            other, DENIED.0,
            "CLOSE failed ({closed}): the lock must remain"
        );
    }
    Ok(())
}

/// The delegation type and the reason of an OPEN reply's no-delegation arm.
fn none_ext(body: &[u8]) -> Result<(u32, u32)> {
    let mut x = Input(body);
    x.take(16)?; // stateid
    x.take(20)?; // change_info4
    x.word()?; // rflags
    let attrs = x.word()?; // attrset bitmap length
    x.take(4 * usize::try_from(attrs).map_err(|_| BAD_XDR)?)?;
    Ok((x.word()?, x.word()?))
}

// 18.16.3: "If the server supports the new _WANT_ flags and the client sends
// one or more of the new flags, then in the event the server does not return a
// delegation, it MUST return a delegation type of OPEN_DELEGATE_NONE_EXT."
// ond_why: WND4_NOT_WANTED is "The client specified
// OPEN4_SHARE_ACCESS_WANT_NO_DELEG"; WND4_CANCELED is "The client specified
// OPEN4_SHARE_ACCESS_WANT_CANCEL". For a want of a delegation on a regular
// file with no conflicting open, no reason named by the RFC for "not wanted",
// "contention", "cancelled", "directory" or an upgrade or downgrade applies;
// which of WND4_RESOURCE, WND4_NOT_SUPP_FTYPE or (for WANT_WRITE)
// WND4_WRITE_DELEG_NOT_SUPP_FTYPE a server without delegations names is left
// to it, and only that set is asserted here (ST-O22: not resolved further).
#[test]
fn st_o22_a_declined_want_says_none_ext_with_a_reason_the_rfc_allows() -> Result<()> {
    const NONE_EXT: u32 = 3;
    const NOT_WANTED: u32 = 0;
    const RESOURCE: u32 = 2;
    const NOT_SUPP_FTYPE: u32 = 3;
    const WRITE_NOT_SUPP_FTYPE: u32 = 4;
    const CANCELED: u32 = 7;
    const WANT_READ: u32 = 0x100;
    const WANT_WRITE: u32 = 0x200;
    const WANT_ANY: u32 = 0x300;
    const WANT_NO: u32 = 0x400;
    const WANT_CANCEL: u32 = 0x500;
    // The two flags that only register a want (RFC 8881 §18.16.3) are "new
    // _WANT_ flags" as well: sent alone they still earn a NONE_EXT answer.
    const WANT_SIGNAL: u32 = 0x10000;
    const WANT_PUSH: u32 = 0x20000;
    let table: [(u32, &[u32]); 7] = [
        (WANT_READ, &[RESOURCE, NOT_SUPP_FTYPE]),
        (
            WANT_WRITE,
            &[RESOURCE, NOT_SUPP_FTYPE, WRITE_NOT_SUPP_FTYPE],
        ),
        (WANT_ANY, &[RESOURCE, NOT_SUPP_FTYPE]),
        (WANT_NO, &[NOT_WANTED]),
        (WANT_CANCEL, &[CANCELED]),
        (WANT_SIGNAL, &[RESOURCE, NOT_SUPP_FTYPE]),
        (WANT_PUSH, &[RESOURCE, NOT_SUPP_FTYPE]),
    ];
    let f = Fixture::new()?;
    files(&f)?;
    for (want, allowed) in table {
        let mut p = f.caller(true)?;
        let open = open_fh(ACCESS_READ | want, 0, b"o")?;
        let reply = f.at(&mut p, Place::Child(b"item"), &open)?;
        assert_eq!(reply.status, 0, "want {want:#x}");
        let (kind, why) = none_ext(&reply.body)?;
        assert_eq!(kind, NONE_EXT, "want {want:#x}");
        assert!(allowed.contains(&why), "want {want:#x}: ond_why {why}");
    }
    Ok(())
}

// 8.2.4 (validation order): wrong filehandle, then wrong client ID, then a
// type that is not valid for the context ("the server MUST return
// NFS4ERR_BAD_STATEID"), and only then "If the 'seqid' field is not zero and
// it is less than the current sequence value ..., return NFS4ERR_OLD_STATEID".
// Each fault below is combined with a stale seqid, so the answer is BAD_STATEID
// only if the earlier check ran first; the stale seqid alone is OLD_STATEID.
#[test]
fn st_s24_a_stale_seqid_loses_to_every_earlier_stateid_fault() -> Result<()> {
    let f = Fixture::new()?;
    files(&f)?;
    let (mut p, mut stranger) = (f.caller(true)?, f.caller(true)?);
    let item = Place::Child(b"item");
    let stale_open = open_item(&f, &mut p, b"o")?;
    let advanced = f.at(&mut p, item, &downgrade(stale_open, ACCESS_BOTH, 0))?;
    assert_eq!(advanced.status, 0, "OPEN_DOWNGRADE");
    let current_open = advanced.stateid()?;
    assert!(
        current_open[0] > stale_open[0],
        "a state change advances the seqid"
    );
    // The stale seqid alone.
    let got = f.at(&mut p, item, &close(stale_open))?.status;
    assert_eq!(got, OLD_STATEID.0);
    // Another file's filehandle, stale seqid.
    let got = f
        .at(&mut p, Place::Child(b"elsewhere"), &close(stale_open))?
        .status;
    assert_eq!(got, BAD_STATE.0);
    // Another client's session, stale seqid.
    let got = f.at(&mut stranger, item, &close(stale_open))?.status;
    assert_eq!(got, BAD_STATE.0);
    // A byte-range lock stateid is the wrong type for CLOSE, stale seqid.
    let first = lock_item(&f, &mut p, current_open, b"holder", 4)?;
    let second = f.at(&mut p, item, &unlock(first, 1))?.stateid()?;
    assert!(second[0] > first[0]);
    let got = f.at(&mut p, item, &close(first))?.status;
    assert_eq!(got, BAD_STATE.0);
    Ok(())
}

// open_owner4.owner is "opaque owner<NFS4_OPAQUE_LIMIT>"
// with NFS4_OPAQUE_LIMIT = 1024 (RFC 8881 section 3.1), and NFS4ERR_BADXDR (15.1.1.1) is
// returned when "the arguments for this operation do not match those
// specified in the XDR definition". An owner of exactly 1024 bytes matches,
// 1025 does not.
#[test]
fn st_o01_an_open_owner_over_the_opaque_limit_is_badxdr() -> Result<()> {
    let f = Fixture::new()?;
    files(&f)?;
    let mut p = f.caller(true)?;
    for (len, want) in [(OPAQUE_LIMIT, 0), (OPAQUE_LIMIT + 1, BAD_XDR.0)] {
        let open = open_fh(ACCESS_READ, 0, &vec![b'a'; len])?;
        let got = f.at(&mut p, Place::Child(b"item"), &open)?.status;
        assert_eq!(got, want, "owner of {len} bytes");
    }
    Ok(())
}

// 18.16.3: "OPEN4_RESULT_CONFIRM is deprecated and MUST NOT be returned by an
// NFSv4.1 server." The other defined result flags are LOCKTYPE_POSIX (0x4),
// PRESERVE_UNLINKED (0x8, "MAY return") and MAY_NOTIFY_LOCK (0x20, "a hint
// only"); the RFC leaves their setting to the server, so a conforming reply
// carries no bit outside those three and never CONFIRM, for a create and for
// an open of an existing file.
#[test]
fn st_o15_open_result_flags_are_only_the_defined_optional_ones() -> Result<()> {
    const ALLOWED: u32 = 0x4 | 0x8 | 0x20;
    const CONFIRM: u32 = 0x2;
    let f = Fixture::new()?;
    files(&f)?;
    let mut p = f.caller(true)?;
    for (tail, name) in [(CREATE_NULL, &b"made"[..]), (NOCREATE_NULL, b"item")] {
        let open = open_named(ACCESS_BOTH, 0, b"o", tail, name)?;
        let reply = f.at(&mut p, Place::Root, &open)?;
        assert_eq!(reply.status, 0, "OPEN {name:?}");
        let flags = Input(reply.body.get(36..).ok_or(BAD_XDR)?).word()?; // after stateid, change_info4
        assert_eq!(flags & CONFIRM, 0, "CONFIRM returned: {flags:#x}");
        assert_eq!(flags & !ALLOWED, 0, "undefined result flag: {flags:#x}");
    }
    Ok(())
}

// 18.16.3: "If the component is of zero length, NFS4ERR_INVAL will be
// returned." This holds for a plain open of an existing directory's
// component and for a create; nothing is opened or created by either.
#[test]
fn st_o17_a_zero_length_component_is_inval() -> Result<()> {
    let f = Fixture::new()?;
    files(&f)?;
    let mut p = f.caller(true)?;
    for tail in [NOCREATE_NULL, CREATE_NULL] {
        // The empty component: `open_named` omits an empty name, so its length
        // word is the last word of the claim.
        let words = [tail, &[0]].concat();
        let open = open_named(ACCESS_BOTH, 0, b"o", &words, b"")?;
        let got = f.at(&mut p, Place::Root, &open)?.status;
        assert_eq!(got, INVAL.0, "{tail:?}");
    }
    assert_eq!(fs::read_dir(&f.root)?.count(), 2, "nothing was created");
    Ok(())
}

// 18.16.3: OPEN4_RESULT_CONFIRM "MUST NOT be returned"; LOCKTYPE_POSIX
// describes the server; PRESERVE_UNLINKED promises the file survives "through
// the grace period after server restart", which an unlinked-open file does not,
// so it stays clear. 18.16.2: cinfo is the directory's change attribute before
// and after; an open that changes nothing leaves it equal.
#[test]
fn st_open_result_flags_and_change_info_describe_the_directory() -> Result<()> {
    const CONFIRM: u32 = 0x2;
    const LOCKTYPE_POSIX: u32 = 0x4;
    const PRESERVE_UNLINKED: u32 = 0x8;
    // Nothing sends CB_NOTIFY_LOCK, so MAY_NOTIFY_LOCK would promise a
    // callback that never comes (§18.16.3).
    const MAY_NOTIFY_LOCK: u32 = 0x20;
    let f = Fixture::new()?;
    files(&f)?;
    let mut p = f.caller(true)?;
    let change =
        |p: &mut Peer| -> Result<u64> { change_of(&f.at(p, Place::Root, &getattr_change())?) };
    let before = change(&mut p)?;
    let create = open_named(ACCESS_BOTH, 0, b"o", CREATE_NULL, b"made")?;
    let reply = f.at(&mut p, Place::Root, &create)?;
    assert_eq!(reply.status, 0, "OPEN create");
    let after = change(&mut p)?;
    let mut x = Input(&reply.body);
    x.take(16)?; // stateid
    let (atomic, was, now) = (x.word()?, x.quad()?, x.quad()?);
    let flags = x.word()?;
    assert_eq!((was, now), (before, after));
    assert_ne!(was, now, "creating a name changes the directory");
    assert_eq!(atomic, 1);
    assert_eq!(flags & CONFIRM, 0, "CONFIRM");
    assert_eq!(flags & LOCKTYPE_POSIX, LOCKTYPE_POSIX, "LOCKTYPE_POSIX");
    assert_eq!(flags & PRESERVE_UNLINKED, 0, "PRESERVE_UNLINKED");
    assert_eq!(flags & MAY_NOTIFY_LOCK, 0, "MAY_NOTIFY_LOCK");
    // Opening a name that exists changes nothing in the directory.
    let existing = open_named(ACCESS_READ, 0, b"p", NOCREATE_NULL, b"item")?;
    let reply = f.at(&mut p, Place::Root, &existing)?;
    assert_eq!(reply.status, 0, "OPEN existing");
    let mut x = Input(&reply.body);
    x.take(16)?;
    x.word()?;
    assert_eq!(x.quad()?, x.quad()?);
    Ok(())
}

/// RFC 8881 §16.2.3.1.2: the special stateid (seqid 1, other 0) names the
/// current stateid.
pub(super) const CURRENT: Stateid = [1, 0, 0, 0];

// 16.2.3.1.2 Figures 4 and 5: the current stateid follows OPEN, LOCK and LOCKU
// and is saved and restored with the filehandle by SAVEFH and RESTOREFH; 8.2.3
// and Figure 6: (1, 0) with no current stateid (PUTFH resets it to the special
// (0, 0)) is BAD_STATE.0. Figure 5 itself WRITEs (1, 0) after a PUTFH, which
// contradicts Figure 6 and 8.2.3; the contradiction is left to the audit note.
// Each case is one COMPOUND that ends in a READ with (1, 0); the operations
// before it set, move or clear the current stateid.
#[test]
fn st_the_current_stateid_follows_16_2_3_1_2() -> Result<()> {
    const OP_SAVEFH: u32 = 32;
    const OP_RESTOREFH: u32 = 31;
    const OP_PUTROOTFH: u32 = 24;
    const OP_LOOKUP: u32 = 15;
    let f = Fixture::new()?;
    files(&f)?;
    // A session whose reply cache holds the longest of these COMPOUNDs.
    let (session, client) = f.sized_session(2048, 8192, 4096)?;
    f.export.volume.complete(client)?;
    let mut p = Peer { session, serial: 0 };
    let open = open_fh(ACCESS_BOTH, 0, b"o")?;
    let lock = lock_new(CURRENT, b"holder", WRITE_LT, 0, 0, 1024)?;
    let unlock = unlock(CURRENT, 1024);
    let read = read(CURRENT, 0, 1);
    let (save, restore) = (raw(OP_SAVEFH, &[]), raw(OP_RESTOREFH, &[]));
    let (root, export) = (raw(OP_PUTROOTFH, &[]), named(OP_LOOKUP, b"v000")?);
    let elsewhere = named(OP_LOOKUP, b"elsewhere")?;
    let downgrade = downgrade(CURRENT, ACCESS_BOTH, 0);
    let close = close(CURRENT);
    let to_elsewhere = [&save, &root, &export, &elsewhere];
    let cases: [(&str, Vec<&Output>, u32); 7] = [
        ("PUTFH leaves (0, 0)", vec![&read], BAD_STATE.0),
        ("OPEN sets the current stateid", vec![&open, &read], 0),
        ("LOCK sets it", vec![&open, &lock, &read], 0),
        ("LOCKU sets it", vec![&open, &lock, &unlock, &read], 0),
        (
            "a stateid of another file",
            [&[&open, &lock, &unlock][..], &to_elsewhere, &[&read]].concat(),
            BAD_STATE.0,
        ),
        (
            "RESTOREFH restores it",
            [
                &[&open, &lock, &unlock][..],
                &to_elsewhere,
                &[&restore, &read],
            ]
            .concat(),
            0,
        ),
        // CLOSE (1, 0) closes the open and leaves the invalid stateid current.
        (
            "after CLOSE",
            vec![&open, &downgrade, &close, &read],
            BAD_STATE.0,
        ),
    ];
    for (label, ops, want) in cases {
        let got = f.at_all(&mut p, Place::Child(b"item"), &ops)?.status;
        assert_eq!(got, want, "{label}");
    }
    Ok(())
}

// 8.2.4 and 18.48.3: a stateid from a previous server instance is never
// recognised ("session semantics prevent" it; TEST_STATEID does not consider a
// previous instance): BAD_STATE.0 everywhere.
#[test]
fn st_stateids_of_a_previous_server_instance_are_bad() -> Result<()> {
    let f = Fixture::new()?;
    files(&f)?;
    let mut p = f.caller(true)?;
    let old = open_item(&f, &mut p, b"o")?;
    let again = Fixture {
        root: f.root.with_extension("again"),
        export: Export {
            sessions: Sessions::new()?,
            volume: Volume::new(&f.root)?,
        },
    };
    let mut q = again.caller(true)?;
    let new = open_item(&again, &mut q, b"o")?;
    assert_ne!(other(old), other(new));
    let ops = [
        ("CLOSE", close(old)),
        ("OPEN_DOWNGRADE", downgrade(old, ACCESS_BOTH, 0)),
        ("FREE_STATEID", free_stateid(old)),
        ("READ", read(old, 0, 1)),
    ];
    for (label, op) in &ops {
        let got = again.at(&mut q, Place::Child(b"item"), op)?.status;
        assert_eq!(got, BAD_STATE.0, "{label}");
    }
    let tested = again.at(&mut q, Place::Child(b"item"), &test_stateid(&[old])?)?;
    assert_eq!(tested.words(), [1, BAD_STATE.0], "TEST_STATEID");
    Ok(())
}

// 9.10: parallel OPENs of one owner on one file each succeed and are ordered
// by the stateid seqid: every reply carries the same "other" and a distinct
// seqid, together 1..=N.
#[test]
fn st_parallel_opens_of_one_owner_get_distinct_ordered_seqids() -> Result<()> {
    const N: u32 = 8;
    let f = Fixture::new()?;
    files(&f)?;
    // One client with N sessions, so N OPENs are in flight at once.
    let (first, client) = f.fresh_session(256)?;
    f.export.volume.complete(client)?;
    let mut peers = vec![Peer {
        session: first,
        serial: 0,
    }];
    for sequence in 2..=N {
        let session = f.create_session(client, sequence, 256)?;
        peers.push(Peer { session, serial: 0 });
    }
    let ids = std::thread::scope(|s| -> Result<Vec<Stateid>> {
        let threads: Vec<_> = peers
            .iter_mut()
            .map(|peer| s.spawn(|| open_item(&f, peer, b"same")))
            .collect();
        threads
            .into_iter()
            .map(|t| t.join().map_err(|_| crate::status::SERVERFAULT)?)
            .collect()
    })?;
    let first = ids.first().ok_or(BAD_XDR)?;
    assert!(ids.iter().all(|id| other(*id) == other(*first)));
    let mut seqs: Vec<u32> = ids.iter().map(|id| id[0]).collect();
    seqs.sort_unstable();
    assert_eq!(seqs, (1..=N).collect::<Vec<_>>());
    Ok(())
}

// 18.18.3: "Valid values for the share_deny field are OPEN4_SHARE_DENY_NONE,
// OPEN4_SHARE_DENY_READ, OPEN4_SHARE_DENY_WRITE, or OPEN4_SHARE_DENY_BOTH. If
// the client specifies other values, the server MUST reply with
// NFS4ERR_INVAL", and the bits of share_access "SHOULD equal the union of the
// share_access bits ... specified for some subset of the OPENs in effect for
// the current open-owner on the current file". An owner that opened READ and
// then WRITE may downgrade to the first OPEN alone; DENY_BOTH is a defined
// value a held open may keep, and deny 4 is not.
#[test]
fn st_o_open_downgrade_to_one_of_two_opens_and_deny_both_are_valid_and_deny_4_is_not() -> Result<()>
{
    const DENY_BOTH: u32 = 3;
    const ACCESS_WRITE: u32 = 2;
    let f = Fixture::new()?;
    files(&f)?;
    let mut p = f.caller(true)?;
    let item = Place::Child(b"item");
    let first = f.at(&mut p, item, &open_fh(ACCESS_READ, 0, b"o")?)?;
    assert_eq!(first.status, 0, "first OPEN");
    let second = f.at(&mut p, item, &open_fh(ACCESS_WRITE, 0, b"o")?)?;
    assert_eq!(second.status, 0, "second OPEN of the same owner");
    let id = second.stateid()?;
    let undefined = f.at(&mut p, item, &downgrade(id, ACCESS_READ, DENY_BOTH + 1))?;
    assert_eq!(undefined.status, INVAL.0, "share_deny 4");
    let one = f.at(&mut p, item, &downgrade(id, ACCESS_READ, 0))?;
    assert_eq!(one.status, 0, "the first OPEN alone");
    let elsewhere = Place::Child(b"elsewhere");
    let denying = f.at(&mut p, elsewhere, &open_fh(ACCESS_BOTH, DENY_BOTH, b"d")?)?;
    assert_eq!(denying.status, 0, "OPEN denying both");
    let kept = f.at(
        &mut p,
        elsewhere,
        &downgrade(denying.stateid()?, ACCESS_BOTH, DENY_BOTH),
    )?;
    assert_eq!(kept.status, 0, "DENY_BOTH kept");
    Ok(())
}

// Isolation: nothing the export holds open may leak into a program the server
// starts later. Every descriptor into the export's directory (its root, its
// recovery files, the handles of objects clients have touched) is close-on-exec
// (O_CLOEXEC, `fdinfo` flags 02000000 octal).
#[test]
fn every_descriptor_into_the_export_is_close_on_exec() -> Result<()> {
    const O_CLOEXEC: u32 = 0o200_0000;
    let f = Fixture::new()?;
    files(&f)?;
    let mut p = f.caller(true)?;
    let open = open_item(&f, &mut p, b"o")?;
    lock_item(&f, &mut p, open, b"holder", 4)?;
    let mut checked = 0;
    for entry in fs::read_dir("/proc/self/fd")? {
        let entry = entry?;
        let Ok(target) = fs::read_link(entry.path()) else {
            continue;
        };
        if !target.starts_with(&f.root) {
            continue;
        }
        let info = fs::read_to_string(Path::new("/proc/self/fdinfo").join(entry.file_name()))?;
        let flags = info
            .lines()
            .find_map(|l| l.strip_prefix("flags:"))
            .and_then(|v| u32::from_str_radix(v.trim(), 8).ok())
            .ok_or(BAD_XDR)?;
        assert_eq!(flags & O_CLOEXEC, O_CLOEXEC, "{target:?} is inheritable");
        checked += 1;
    }
    assert!(checked > 1, "{checked} descriptors into the export");
    Ok(())
}
