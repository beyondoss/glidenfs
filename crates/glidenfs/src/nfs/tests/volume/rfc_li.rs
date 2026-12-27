//! Locking and I/O rows of `verify/audit/` that no earlier test checked
//! independently (lane RT-li). Each expectation comes from the RFC 8881
//! sentences quoted above its test; where the RFC allows several answers the
//! whole allowed set is accepted, and what changed is checked against the
//! answer given.
use super::*;

const READ_LT: u32 = 1;
const WRITEW_LT: u32 = 4;
const INVAL_: u32 = 22;
const ISDIR_: u32 = 21;
const ACCESS_: u32 = 13;
const NOTSUPP_: u32 = 10004;
const DENIED_: u32 = 10010;
const EXPIRED_: u32 = 10011;
const LOCKED_: u32 = 10012;
const BAD_STATEID_: u32 = 10025;
const LOCK_RANGE_: u32 = 10028;
const SYMLINK_: u32 = 10029;
const OPENMODE_: u32 = 10038;
const LOCK_NOTSUPP_: u32 = 10043;
const DEADLOCK_: u32 = 10045;
const ADMIN_REVOKED_: u32 = 10047;
const BADSESSION_: u32 = 10052;
const DEADSESSION_: u32 = 10078;
const WRONG_TYPE_: u32 = 10083;
const DELEG_REVOKED_: u32 = 10087;
const OP_RELEASE_LOCKOWNER: u32 = 39;

fn item(f: &Fixture) -> Result<()> {
    fs::write(f.root.join("item"), b"original")?;
    Ok(())
}

fn send(f: &Fixture, p: &mut Peer, op: &Output) -> Result<Reply> {
    f.at(p, Place::Child(b"item"), op)
}

fn opened(f: &Fixture, p: &mut Peer, access: u32, deny: u32, owner: &[u8]) -> Result<Stateid> {
    let reply = send(f, p, &open_fh(access, deny, owner)?)?;
    assert_eq!(reply.status, 0, "OPEN {access}/{deny}");
    reply.stateid()
}

/// Whether `p`, under a lock-owner of its own, would be refused a lock.
fn conflicts(f: &Fixture, p: &mut Peer, kind: u32, offset: u64, len: u64) -> Result<bool> {
    let got = send(f, p, &lock_test(kind, offset, len, b"probe")?)?.status;
    assert!(got == 0 || got == DENIED_, "LOCKT: {got}");
    Ok(got == DENIED_)
}

/// The holder's clientid in a LOCK4denied (§18.10.2: offset, length,
/// locktype, then lock_owner4).
fn denied_holder(reply: &Reply) -> Result<u64> {
    let mut x = Input(&reply.results);
    x.take(8)?; // opcode, status
    x.take(16)?; // offset, length
    x.word()?; // locktype
    Ok(x.quad()?)
}

// LK-08. RFC 8881 18.10.3: on NFS4ERR_DENIED, "it MUST set the clientid field
// of the owner field of the denied field" to the client that holds the
// conflicting lock. LOCK and LOCKT from another client name the holder, not
// themselves.
#[test]
fn lk_08_a_denial_names_the_holding_client() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let (mut a, holder) = f.caller_client(true, 8192, 4096)?;
    let (mut b, asker) = f.caller_client(true, 8192, 4096)?;
    assert_ne!(holder.0, asker.0);
    let open = opened(&f, &mut a, 3, 0, b"o")?;
    let held = lock_new(open, b"mine", WRITE_LT, 0, 0, 10)?;
    assert_eq!(send(&f, &mut a, &held)?.status, 0, "LOCK");
    let tested = send(&f, &mut b, &lock_test(WRITE_LT, 0, 10, b"theirs")?)?;
    assert_eq!(tested.status, DENIED_);
    assert_eq!(denied_holder(&tested)?, holder.0, "LOCKT");
    let other = opened(&f, &mut b, 3, 0, b"o")?;
    let clash = lock_new(other, b"theirs", WRITE_LT, 0, 5, 1)?;
    let refused = send(&f, &mut b, &clash)?;
    assert_eq!(refused.status, DENIED_);
    assert_eq!(denied_holder(&refused)?, holder.0, "LOCK");
    Ok(())
}

// LK-22. RFC 8881 9.3 and 15.1.8.2: NFS4ERR_DEADLOCK is returned only for a
// waiting type "and the server has detected a deadlock"; detection is not
// required, so two lock-owners waiting on each other are each told DENIED or
// DEADLOCK, never granted, and both keep what they hold.
#[test]
fn lk_22_a_cycle_of_waiting_locks_is_denied_or_deadlock() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let (mut a, mut b, mut c) = (f.caller(true)?, f.caller(true)?, f.caller(true)?);
    let (ao, bo) = (
        opened(&f, &mut a, 3, 0, b"a")?,
        opened(&f, &mut b, 3, 0, b"b")?,
    );
    let first = send(&f, &mut a, &lock_new(ao, b"la", WRITE_LT, 0, 0, 1)?)?;
    let second = send(&f, &mut b, &lock_new(bo, b"lb", WRITE_LT, 0, 1, 1)?)?;
    assert_eq!((first.status, second.status), (0, 0));
    for (p, held, at) in [
        (&mut a, first.stateid()?, 1),
        (&mut b, second.stateid()?, 0),
    ] {
        let got = send(&f, p, &lock_existing(held, WRITEW_LT, at, 1))?.status;
        assert!(got == DENIED_ || got == DEADLOCK_, "byte {at}: {got}");
    }
    assert!(conflicts(&f, &mut c, READ_LT, 0, 1)?);
    assert!(conflicts(&f, &mut c, READ_LT, 1, 1)?);
    Ok(())
}

// LK-24. RFC 8881 9.3: a WRITE_LT to READ_LT request "will succeed" if atomic
// downgrade is supported and is otherwise NFS4ERR_LOCK_NOTSUPP; the same for
// an upgrade with no conflict (18.10.4 adds NFS4ERR_LOCK_RANGE for a server
// without POSIX semantics). After a refusal the old lock stands.
#[test]
fn lk_24_upgrade_and_downgrade_are_done_or_refused_and_leave_what_they_say() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let (mut a, mut b) = (f.caller(true)?, f.caller(true)?);
    let open = opened(&f, &mut a, 3, 0, b"a")?;
    let first = send(&f, &mut a, &lock_new(open, b"l", WRITE_LT, 0, 0, 4)?)?;
    assert_eq!(first.status, 0, "LOCK");
    let mut held = first.stateid()?;
    let mut write_locked = true;
    for kind in [READ_LT, WRITE_LT] {
        let reply = send(&f, &mut a, &lock_existing(held, kind, 0, 4))?;
        match reply.status {
            0 => {
                held = reply.stateid()?;
                write_locked = kind == WRITE_LT;
            }
            got => assert!(
                got == LOCK_NOTSUPP_ || got == LOCK_RANGE_,
                "to type {kind}: {got}"
            ),
        }
        assert!(conflicts(&f, &mut b, WRITE_LT, 0, 4)?, "held either way");
        assert_eq!(conflicts(&f, &mut b, READ_LT, 0, 4)?, write_locked);
    }
    Ok(())
}

// LK-42. RFC 8881 18.10.4: "LOCK operations are subject to permission checks
// and to checks against the access type of the associated file. However, the
// specific right and modes required for various types of locks reflect the
// semantics of the server-exported file system, and are not specified by the
// protocol. For example, Windows 2000 allows a write lock of a file open for
// read access". So a write lock on a read-only open is granted or refused
// (15.1.8.8 OPENMODE, or ACCESS), and a refusal locks nothing. A read lock
// on it is granted.
#[test]
fn lk_42_a_write_lock_on_a_read_open_is_granted_or_refused_whole() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let (mut a, mut b) = (f.caller(true)?, f.caller(true)?);
    let open = opened(&f, &mut a, 1, 0, b"a")?;
    let read_lock = send(&f, &mut a, &lock_new(open, b"r", READ_LT, 0, 0, 1)?)?;
    assert_eq!(read_lock.status, 0, "read lock");
    let got = send(&f, &mut a, &lock_new(open, b"w", WRITE_LT, 0, 10, 1)?)?.status;
    assert!([0, OPENMODE_, ACCESS_].contains(&got), "write lock: {got}");
    assert_eq!(conflicts(&f, &mut b, READ_LT, 10, 1)?, got == 0);
    Ok(())
}

// LK-49. RFC 8881 17 (Table 17): RELEASE_LOCKOWNER is "MNI" (mandatory
// not-to-implement) in NFSv4.1, and 15.1.1.5: a request for such an operation
// is NFS4ERR_NOTSUPP. The named lock-owner keeps its lock.
#[test]
fn lk_49_release_lockowner_is_notsupp_and_releases_nothing() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let (mut a, client) = f.caller_client(true, 8192, 4096)?;
    let mut b = f.caller(true)?;
    let open = opened(&f, &mut a, 3, 0, b"a")?;
    let held = lock_new(open, b"keeper", WRITE_LT, 0, 0, 4)?;
    assert_eq!(send(&f, &mut a, &held)?.status, 0, "LOCK");
    let mut release = Output::default();
    release.word(OP_RELEASE_LOCKOWNER);
    release.quad(client.0);
    release.opaque(b"keeper")?;
    assert_eq!(send(&f, &mut a, &release)?.status, NOTSUPP_);
    assert!(conflicts(&f, &mut b, READ_LT, 0, 4)?);
    Ok(())
}

// W-11. RFC 8881 18.38.3: once a FREE_STATEID succeeds, "any subsequent use of
// that stateid will result in an NFS4ERR_BAD_STATEID error"; 8.2.4: a stateid
// matching no table entry is NFS4ERR_BAD_STATEID, which is what a closed open
// stateid is (18.2.4: the stateid is no longer valid). WRITE with either
// changes nothing.
#[test]
fn w_11_write_under_a_freed_or_closed_stateid_is_bad_stateid() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let mut p = f.caller(true)?;
    let open = opened(&f, &mut p, 3, 0, b"o")?;
    let locked = send(&f, &mut p, &lock_new(open, b"l", WRITE_LT, 0, 0, 4)?)?;
    let lock = locked.stateid()?;
    let unlocked = send(&f, &mut p, &unlock(lock, 4))?;
    assert_eq!(unlocked.status, 0, "LOCKU");
    let lock = unlocked.stateid()?;
    assert_eq!(send(&f, &mut p, &free_stateid(lock))?.status, 0, "FREE");
    let freed = send(&f, &mut p, &write(lock, 0, 2, b"X")?)?.status;
    assert_eq!(freed, BAD_STATEID_, "freed lock stateid");
    assert_eq!(send(&f, &mut p, &close(open))?.status, 0, "CLOSE");
    let closed = send(&f, &mut p, &write(open, 0, 2, b"X")?)?.status;
    assert_eq!(closed, BAD_STATEID_, "closed open stateid");
    assert_eq!(fs::read(f.root.join("item"))?, b"original");
    Ok(())
}

// W-11, RV-01, RV-04. RFC 8881 8.4.3: once a lease has expired the state
// "MUST be revoked as necessary so as to avoid interfering with ...
// conflicting requests", or the session and client ID invalidated. So another
// client gets the conflicting lock, and the silent one is then refused: by its
// session (BADSESSION, DEADSESSION) or, if that was kept, by its stateids
// (8.5: EXPIRED, ADMIN_REVOKED or DELEG_REVOKED; BAD_STATEID if discarded),
// in WRITE and in TEST_STATEID alike. It writes nothing.
#[test]
fn rv_01_a_revoked_stateid_writes_nothing_and_does_not_test_ok() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    f.export.core.freeze_for_test();
    let lease = u64::from(crate::lease::LEASE_SECONDS);
    let (mut a, mut b) = (f.caller(true)?, f.caller(true)?);
    let ao = opened(&f, &mut a, 3, 0, b"a")?;
    let locked = send(&f, &mut a, &lock_new(ao, b"l", WRITE_LT, 0, 0, 4)?)?;
    assert_eq!(locked.status, 0, "LOCK");
    let lock = locked.stateid()?;
    let bo = opened(&f, &mut b, 3, 0, b"b")?;
    f.export.core.run_to_for_test(lease - 1);
    assert!(conflicts(&f, &mut b, WRITE_LT, 0, 4)?, "lease running");
    f.export.core.run_to_for_test(lease + lease / 2);
    let taken = send(&f, &mut b, &lock_new(bo, b"l", WRITE_LT, 0, 0, 4)?)?;
    assert_eq!(taken.status, 0, "conflicting LOCK after expiry");
    let revoked = [BAD_STATEID_, EXPIRED_, ADMIN_REVOKED_, DELEG_REVOKED_];
    let gone = [BADSESSION_, DEADSESSION_];
    for id in [lock, ao] {
        let got = send(&f, &mut a, &write(id, 0, 2, b"X")?)?.status;
        assert!(
            revoked.contains(&got) || gone.contains(&got),
            "WRITE under revoked state: {got}"
        );
    }
    let tested = send(&f, &mut a, &test_stateid(&[lock, ao])?)?;
    if tested.status == 0 {
        let words = tested.words();
        assert_eq!(words.first(), Some(&2), "TEST_STATEID count");
        for got in words.iter().skip(1) {
            assert!(revoked.contains(got), "TEST_STATEID: {got}");
        }
    } else {
        assert!(gone.contains(&tested.status), "{}", tested.status);
    }
    assert_eq!(fs::read(f.root.join("item"))?, b"original");
    Ok(())
}

// R-10. RFC 8881 9.1.2: for a READ under a write-only open the server "may
// perform the corresponding check on the access mode, or it may choose to
// allow READ". So OK or NFS4ERR_OPENMODE. "However, even if READs are allowed
// in these circumstances, the server MUST still check for locks that conflict
// with the READ (e.g., another OPEN specified OPEN4_SHARE_DENY_READ ...)": with
// another open denying reads, it is refused (OPENMODE or LOCKED).
#[test]
fn r_10_read_under_a_write_only_open_still_honours_deny_read() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let (mut a, mut b) = (f.caller(true)?, f.caller(true)?);
    let writer = opened(&f, &mut a, 2, 0, b"a")?;
    let free = send(&f, &mut a, &read(writer, 0, 4))?.status;
    assert!(free == 0 || free == OPENMODE_, "alone: {free}");
    opened(&f, &mut b, 1, 1, b"b")?;
    let denied = send(&f, &mut a, &read(writer, 0, 4))?.status;
    assert!(
        denied == OPENMODE_ || denied == LOCKED_,
        "under DENY_READ: {denied}"
    );
    Ok(())
}

// S-03. RFC 8881 18.30.3: setting the size "has the same locking requirements
// as a corresponding WRITE" and changes file data, which only a regular file
// has. Of SETATTR's errors (15.2) the ones for another type are INVAL and
// WRONG_TYPE; the specific ISDIR and SYMLINK (15.1.2) are accepted too.
#[test]
fn s_03_setattr_size_on_a_non_regular_file_is_refused() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("item"), b"original")?;
    fs::create_dir(f.root.join("dir"))?;
    std::os::unix::fs::symlink("item", f.root.join("link"))?;
    assert!(
        std::process::Command::new("mkfifo")
            .arg(f.root.join("fifo"))
            .status()?
            .success()
    );
    let mut p = f.caller(true)?;
    for (name, specific) in [
        (&b"dir"[..], ISDIR_),
        (b"link", SYMLINK_),
        (b"fifo", WRONG_TYPE_),
    ] {
        let got = f.on(&mut p, name, &truncate(ANONYMOUS, 0)?)?.status;
        assert!(
            [specific, INVAL_, WRONG_TYPE_].contains(&got),
            "{name:?}: {got}"
        );
    }
    assert_eq!(fs::read(f.root.join("item"))?, b"original");
    Ok(())
}
