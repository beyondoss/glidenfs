//! Stateid, share and lock rows through COMPOUND (RFC 8881 §8, §9, §18).
use super::*;
use crate::status::{
    BAD_STATE, DENIED, ISDIR, LOCKED, LOCKS_HELD, NO_GRACE, OLD_STATEID, SYMLINK, WRONG_TYPE,
};
use std::collections::HashSet;

fn item(f: &Fixture) -> Result<()> {
    fs::write(f.root.join("item"), b"original")?;
    Ok(())
}

fn tested(f: &Fixture, peer: &mut Peer, id: Stateid) -> Result<u32> {
    let reply = f.expect(peer, b"item", &test_stateid(&[id])?, 0, "TEST_STATEID")?;
    // The reply is the count, then one status per stateid.
    let w = reply.words();
    assert_eq!(w.first(), Some(&1));
    w.get(1).copied().ok_or(BAD_XDR)
}

// 8.2.3: anonymous (0, 0) and the all-ones READ bypass are denied by an open's
// deny mode ("access will be denied"); WRITE and SETATTR of the size treat
// bypass as anonymous; for READ the server MAY grant it anyway, and this
// server does not (pinned here so a change is deliberate). 9.7: a deny mode
// holds whatever the holder's own access. Table 12 lists LOCKED, not
// SHARE_DENIED, as the denial.
#[test]
fn anonymous_and_bypass_stateids_honour_an_opens_deny_mode() -> Result<()> {
    // (share_deny, READ denied, WRITE and SETATTR denied)
    for (deny, reads, writes) in [
        (0, false, false),
        (1, true, false),
        (2, false, true),
        (3, true, true),
    ] {
        for holder_access in [1, 3] {
            let f = Fixture::new()?;
            item(&f)?;
            let (mut holder, mut other) = (f.caller(true)?, f.caller(true)?);
            let held = f
                .expect(
                    &mut holder,
                    b"item",
                    &open_fh(holder_access, deny, b"holder")?,
                    0,
                    "OPEN",
                )?
                .stateid()?;
            for id in [ANONYMOUS, BYPASS] {
                let want = |denied: bool| if denied { LOCKED.0 } else { 0 };
                let label = format!("{id:?}, deny {deny}, holder access {holder_access}");
                f.expect(
                    &mut other,
                    b"item",
                    &read(id, 0, 4),
                    want(reads),
                    &format!("READ {label}"),
                )?;
                f.expect(
                    &mut other,
                    b"item",
                    &write(id, 0, 0, b"zz")?,
                    want(writes),
                    &format!("WRITE {label}"),
                )?;
                f.expect(
                    &mut other,
                    b"item",
                    &truncate(id, 8)?,
                    want(writes),
                    &format!("SETATTR {label}"),
                )?;
            }
            f.expect(&mut holder, b"item", &close(held), 0, "CLOSE")?;
        }
    }
    Ok(())
}

// 8.4.2.1 and 15.1.9.3 (NFS4ERR_NO_GRACE): "There is no active grace period
// applying to the file system object for which the request was made." A
// reclaim then gets exactly NFS4ERR_NO_GRACE: OPEN with CLAIM_PREVIOUS and a
// LOCK with reclaim set, from a client that has finished (or never needed)
// reclaiming, on a server that never restarted.
#[test]
fn g_07_a_reclaim_outside_a_grace_period_is_exactly_no_grace() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let mut peer = f.caller(true)?;
    let previous = open_claim(1, 0, b"o", CLAIM_PREVIOUS)?;
    f.expect(
        &mut peer,
        b"item",
        &previous,
        NO_GRACE.0,
        "OPEN CLAIM_PREVIOUS",
    )?;
    let id = f
        .expect(&mut peer, b"item", &open_fh(3, 0, b"o")?, 0, "OPEN")?
        .stateid()?;
    let reclaim = lock_new(id, b"holder", WRITE_LT, 1, 0, 5)?;
    f.expect(&mut peer, b"item", &reclaim, NO_GRACE.0, "LOCK reclaim")?;
    Ok(())
}

// LK-46, LK-47, ST-F02, ST-F04, ST-F07, ST-F10, ST-F14, ST-F16.
// 18.38.3: "The FREE_STATEID operation is used to free a stateid that no
// longer has any associated locks (including opens, byte-range locks,
// delegations, and layouts) ... If there are valid locks (of any kind)
// associated with the stateid in question, the error NFS4ERR_LOCKS_HELD will
// be returned, and the associated stateid will not be freed. ... Once a
// successful FREE_STATEID is done for a given stateid, any subsequent use of
// that stateid will result in an NFS4ERR_BAD_STATEID error." 18.38.2: the
// success reply is the status alone. 8.2.4: a byte-range lock stateid
// "remains valid even if a LOCKU frees all remaining locks ... unless the
// client frees the stateids via the FREE_STATEID"; the open is untouched, and
// the lock-owner starts over with a new stateid.
#[test]
fn st_f16_free_stateid_ok_only_once_no_locks_remain() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let mut p = f.caller(true)?;
    let open = f
        .expect(&mut p, b"item", &open_fh(3, 0, b"o")?, 0, "OPEN")?
        .stateid()?;
    let held = f
        .expect(
            &mut p,
            b"item",
            &lock_new(open, b"holder", WRITE_LT, 0, 0, 5)?,
            0,
            "LOCK",
        )?
        .stateid()?;
    // A live lock: LOCKS_HELD, and the stateid is not freed.
    f.expect(
        &mut p,
        b"item",
        &free_stateid(held),
        LOCKS_HELD.0,
        "FREE of a held lock",
    )?;
    assert_eq!(tested(&f, &mut p, held)?, 0);
    // An open is a lock "of any kind", and stays valid.
    f.expect(
        &mut p,
        b"item",
        &free_stateid(open),
        LOCKS_HELD.0,
        "FREE of an open",
    )?;
    assert_eq!(tested(&f, &mut p, open)?, 0);
    // LOCKU of everything leaves the stateid valid, with the same other ...
    let freed = f
        .expect(&mut p, b"item", &unlock(held, 5), 0, "LOCKU")?
        .stateid()?;
    assert_eq!(freed.get(1..), held.get(1..));
    assert_eq!(tested(&f, &mut p, freed)?, 0);
    // ... until FREE_STATEID, which now succeeds with no result body ...
    let done = f.expect(&mut p, b"item", &free_stateid(freed), 0, "FREE")?;
    assert!(done.body.is_empty());
    // ... after which every use is BAD_STATEID.
    assert_eq!(tested(&f, &mut p, freed)?, BAD_STATE.0);
    f.expect(
        &mut p,
        b"item",
        &free_stateid(freed),
        BAD_STATE.0,
        "second FREE",
    )?;
    f.expect(
        &mut p,
        b"item",
        &unlock(freed, 5),
        BAD_STATE.0,
        "LOCKU after FREE",
    )?;
    // The lock-owner starts over with a fresh stateid on the same open.
    let again = f
        .expect(
            &mut p,
            b"item",
            &lock_new(open, b"holder", WRITE_LT, 0, 0, 5)?,
            0,
            "relock",
        )?
        .stateid()?;
    assert_eq!(again[0], 1);
    assert_ne!(again.get(1..), freed.get(1..));
    f.expect(&mut p, b"item", &unlock(again, 5), 0, "LOCKU")?;
    f.expect(&mut p, b"item", &close(open), 0, "CLOSE")?;
    Ok(())
}

// LK-37, LK-48. 8.2.4: stateids are qualified by the client of the session;
// a stateid of another client is NFS4ERR_BAD_STATEID, whatever its seqid
// (zero means "latest", 8.2.2). 18.48: TEST_STATEID reports it per stateid.
// The holder's lock is untouched and still conflicts (9.1.2).
#[test]
fn lk_37_48_another_clients_lock_stateid_is_bad_stateid_everywhere() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let (mut a, mut b) = (f.caller(true)?, f.caller(true)?);
    let open = f
        .expect(&mut a, b"item", &open_fh(3, 0, b"o")?, 0, "OPEN")?
        .stateid()?;
    let id = f
        .expect(
            &mut a,
            b"item",
            &lock_new(open, b"a", WRITE_LT, 0, 0, 4)?,
            0,
            "LOCK",
        )?
        .stateid()?;
    f.expect(
        &mut b,
        b"item",
        &open_fh(3, 0, b"p")?,
        0,
        "OPEN by the other client",
    )?;
    for seq in [0, id[0]] {
        let theirs = [seq, id[1], id[2], id[3]];
        f.expect(&mut b, b"item", &unlock(theirs, 4), BAD_STATE.0, "LOCKU")?;
        f.expect(
            &mut b,
            b"item",
            &lock_existing(theirs, WRITE_LT, 5, 1),
            BAD_STATE.0,
            "LOCK",
        )?;
        f.expect(
            &mut b,
            b"item",
            &free_stateid(theirs),
            BAD_STATE.0,
            "FREE_STATEID",
        )?;
    }
    assert_eq!(tested(&f, &mut b, id)?, BAD_STATE.0);
    assert_eq!(tested(&f, &mut a, id)?, 0);
    f.expect(
        &mut b,
        b"item",
        &lock_test(WRITE_LT, 0, 1, b"p")?,
        DENIED.0,
        "LOCKT",
    )?;
    Ok(())
}

// ST-T10.
// 18.48.3: TEST_STATEID returns "the status code that would be returned if
// that stateid were to be used in normal operation", one per stateid in
// order, open and lock stateids alike: "The valid status values ... are
// NFS4ERR_OK, NFS4ERR_BAD_STATEID, NFS4ERR_OLD_STATEID, NFS4ERR_EXPIRED,
// NFS4ERR_ADMIN_REVOKED, and NFS4ERR_DELEG_REVOKED"; the last three are for
// revoked state (8.2.4) and nothing is revoked here. "Special stateids are
// always considered invalid (BAD_STATEID)." 8.2.4: a seqid of zero is not
// checked, a seqid below the current one is OLD_STATEID, above is
// BAD_STATEID, and another client's stateid is BAD_STATEID.
#[test]
fn test_stateid_answers_each_stateid_in_order() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let (mut p, mut stranger) = (f.caller(true)?, f.caller(true)?);
    let first = f
        .expect(&mut p, b"item", &open_fh(3, 0, b"o")?, 0, "OPEN")?
        .stateid()?;
    let current = f
        .expect(
            &mut p,
            b"item",
            &downgrade(first, 3, 0),
            0,
            "OPEN_DOWNGRADE",
        )?
        .stateid()?;
    let state = f
        .expect(
            &mut p,
            b"item",
            &lock_new(current, b"holder", WRITE_LT, 0, 0, 3)?,
            0,
            "LOCK",
        )?
        .stateid()?;
    let with_seq = |id: Stateid, seq: u32| [seq, id[1], id[2], id[3]];
    let answers = |f: &Fixture, p: &mut Peer, ids: &[Stateid]| -> Result<Vec<u32>> {
        let words = f
            .expect(p, b"item", &test_stateid(ids)?, 0, "TEST_STATEID")?
            .words();
        assert_eq!(words.first().copied(), u32::try_from(ids.len()).ok());
        Ok(words.get(1..).unwrap_or_default().to_vec())
    };
    assert_eq!(answers(&f, &mut p, &[])?, Vec::<u32>::new());
    let ids = [
        current,
        ANONYMOUS,
        state,
        BYPASS,
        [1, 0, 0, 0],
        [u32::MAX, 0, 0, 0],
        [1, 0x0303_0303, 0x0303_0303, 0x0303_0303],
        with_seq(state, 0),
        with_seq(state, state[0] + 1),
        first,
        with_seq(current, 0),
        with_seq(current, current[0] + 1),
        [1, 0x5a5a_5a5a, 0x5a5a_5a5a, 0x5a5a_5a5a],
    ];
    let (ok, old, bad) = (0, OLD_STATEID.0, BAD_STATE.0);
    assert_eq!(
        answers(&f, &mut p, &ids)?,
        [ok, bad, ok, bad, bad, bad, bad, ok, bad, old, ok, bad, bad]
    );
    // A second range by the same lock-owner advances the lock stateid.
    let moved = f
        .expect(
            &mut p,
            b"item",
            &lock_existing(state, WRITE_LT, 10, 3),
            0,
            "LOCK",
        )?
        .stateid()?;
    assert_eq!(answers(&f, &mut p, &[state, moved])?, [old, ok]);
    // Another client's session never sees this client's stateids as valid.
    assert_eq!(answers(&f, &mut stranger, &[current, moved])?, [bad, bad]);
    Ok(())
}

// 18.10.3: "In all other cases, NFS4ERR_WRONG_TYPE" for a file that is not a
// regular file or directory (a FIFO, socket); 18.10.3 names NFS4ERR_ISDIR
// for a directory and NFS4ERR_SYMLINK for a symbolic link. 18.11.3 and
// 18.12.3 give the same error rule for LOCKT and LOCKU. The type error comes
// first: the stateid is never consulted, whether it is real or made up.
#[test]
fn lk_15_non_regular_files_get_the_type_error_for_every_lock_operation() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    fs::create_dir(f.root.join("dir"))?;
    std::os::unix::fs::symlink("item", f.root.join("link"))?;
    assert!(
        std::process::Command::new("mkfifo")
            .arg(f.root.join("fifo"))
            .status()?
            .success()
    );
    let _socket = std::os::unix::net::UnixListener::bind(f.root.join("sock"))?;
    let mut p = f.caller(true)?;
    let real = f
        .expect(&mut p, b"item", &open_fh(3, 0, b"o")?, 0, "OPEN")?
        .stateid()?;
    let made_up = [1, 0x0303_0303, 0x0303_0303, 0x0303_0303];
    let cases = [
        (Place::Pseudo, ISDIR.0),
        (Place::Root, ISDIR.0),
        (Place::Child(b"dir"), ISDIR.0),
        (Place::Child(b"link"), SYMLINK.0),
        (Place::Child(b"fifo"), WRONG_TYPE.0),
        (Place::Child(b"sock"), WRONG_TYPE.0),
    ];
    for (place, want) in cases {
        for id in [real, made_up] {
            for (label, op) in [
                ("LOCK new", lock_new(id, b"a", WRITE_LT, 0, 0, 1)?),
                ("LOCK existing", lock_existing(id, WRITE_LT, 0, 1)),
                ("LOCKT", lock_test(WRITE_LT, 0, 1, b"a")?),
                ("LOCKU", unlock(id, 1)),
            ] {
                let got = f.at(&mut p, place, &op)?.status;
                assert_eq!(got, want, "{label} with stateid {id:?}");
            }
        }
    }
    Ok(())
}

// LK-62. 8.2.3 reserves the all-zero and all-ones `other`; 8.2.4 forbids
// reusing an `other` for another purpose within a client. Every new open
// and lock stateid has a fresh `other`, never a reserved one, and a first
// seqid of 1 (8.2.2).
#[test]
fn lk_62_other_values_are_distinct_and_never_special() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let mut p = f.caller(true)?;
    let open = f
        .expect(&mut p, b"item", &open_fh(3, 0, b"o")?, 0, "OPEN")?
        .stateid()?;
    let mut seen = HashSet::from([open[1..].to_vec()]);
    let mut check = |id: Stateid| {
        assert_eq!(id[0], 1);
        assert!(id[1..] != [0; 3] && id[1..] != [u32::MAX; 3]);
        assert!(seen.insert(id[1..].to_vec()), "{id:?} reuses an other");
    };
    for i in 0_u32..64 {
        let lock = lock_new(open, &i.to_be_bytes(), 1, 0, 0, 1)?;
        check(f.expect(&mut p, b"item", &lock, 0, "LOCK")?.stateid()?);
    }
    for i in 0_u32..200 {
        let name = format!("o{i}");
        check(
            f.expect(&mut p, b"item", &open_fh(1, 0, name.as_bytes())?, 0, "OPEN")?
                .stateid()?,
        );
    }
    Ok(())
}
