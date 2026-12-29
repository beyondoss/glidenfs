//! Recovery after a restart through COMPOUND (RFC 8881 §8.4.2, §15.1.9,
//! §18.16.3, §18.51). The first server publishes its clients' state to a
//! recovery book; a second server over the same book is the restart, and the
//! clients return with the same EXCHANGE_ID owners.
use super::*;
use crate::status::{
    DENIED, GRACE, ISDIR, NO_FH, NO_GRACE, RECLAIM_BAD, RECLAIM_CONFLICT, SHARE_DENIED,
};
use crate::{export::Start, volume::ext4::Ext4};
use glidenfs_kernels::identity::{Credentials, Policy};

const OP_RECLAIM_COMPLETE: u32 = 58;
const READ_LT: u32 = 1;
const ITEM: &[u8] = b"item";
const READ_ACCESS: u32 = 1;
const BOTH_ACCESS: u32 = 3;
const DENY_BOTH: u32 = 3;
/// open_delegation_type4 values (RFC 8881 §18.16.1): READ and WRITE.
const DELEGATE_READ: u32 = 1;
const DELEGATE_WRITE: u32 = 2;

/// SETATTR of the size and the mode together (§5.8, attributes 4 and 33).
fn truncate_and_mode(id: Stateid, size: u64, mode: u32) -> Result<Output> {
    let mut a = Output::default();
    a.word(34);
    a.words(&id);
    a.words(&[2, 1 << 4, 1 << 1]);
    let mut values = size.to_be_bytes().to_vec();
    values.extend_from_slice(&mode.to_be_bytes());
    a.opaque(&values)?;
    Ok(a)
}

/// What a client of the first server had published when it stopped.
#[derive(Clone, Copy)]
enum Before {
    /// RECLAIM_COMPLETE and its first state: eligible to reclaim.
    Published,
    /// RECLAIM_COMPLETE alone: no state to reclaim, but a client of the
    /// previous incarnation that grace waits for.
    CompletedOnly,
}

/// A server restarted over the recovery book of its predecessor.
struct Recovery {
    /// The predecessor owns the book's directory.
    _before: Fixture,
    after: Fixture,
}

fn recovery(clients: &[(&[u8], Before)]) -> Result<Recovery> {
    let mut before = Fixture::new()?;
    fs::write(before.root.join("item"), b"data")?;
    let book = before.root.clone();
    before.export_mut()?.recover_from(&book)?;
    let mut published = vec![];
    for (owner, how) in clients {
        let (session, _) = before.owned_session(owner, 256, 8192, 256)?;
        let mut peer = Peer { session, serial: 0 };
        let mut done = Output::default();
        done.words(&[58, 0]);
        assert_eq!(before.at(&mut peer, Place::Nothing, &done)?.status, 0);
        if matches!(how, Before::Published) {
            published.push(peer);
        }
    }
    for mut peer in published {
        // The first state a client holds is what it may reclaim (§8.4.3).
        let open = open_named(1, 0, b"first", &[0, 0], b"item")?;
        assert_eq!(before.at(&mut peer, Place::Root, &open)?.status, 0);
    }
    let mut after = Fixture::new()?;
    fs::write(after.root.join("item"), b"data")?;
    after.export_mut()?.recover_from(&book)?;
    Ok(Recovery {
        _before: before,
        after,
    })
}

impl Recovery {
    /// The client of `owner` back after the restart, before any RECLAIM_COMPLETE.
    fn client(&self, owner: &[u8]) -> Result<Peer> {
        let (session, _) = self.after.owned_session(owner, 256, 8192, 256)?;
        Ok(Peer { session, serial: 0 })
    }

    /// One COMPOUND on `item` and its status.
    fn status(&self, p: &mut Peer, place: Place<'_>, op: &Output) -> Result<u32> {
        Ok(self.after.at(p, place, op)?.status)
    }

    /// RECLAIM_COMPLETE (§18.51.3), global.
    fn complete(&self, p: &mut Peer) -> Result<()> {
        let mut op = Output::default();
        op.words(&[OP_RECLAIM_COMPLETE, 0]);
        assert_eq!(self.status(p, Place::Nothing, &op)?, 0, "RECLAIM_COMPLETE");
        Ok(())
    }

    fn item(&self, p: &mut Peer, op: &Output) -> Result<u32> {
        self.status(p, Place::Child(ITEM), op)
    }
}

const BOTH_OWNERS: [(&[u8], Before); 2] = [
    (b"first", Before::Published),
    (b"second", Before::Published),
];

// RFC 8881 8.4.2.1: "NFS4ERR_GRACE" for READ, WRITE and SETATTR while a
// reclaim is pending (15.1.9.2 lists them), and the ordinary operations
// resume once every pending client completed. The server MAY refuse all
// I/O until then (8.4.2.1.1 note about DAC). None of the three may run.
#[test]
fn read_write_and_size_setattr_wait_for_the_grace_period() -> Result<()> {
    let r = recovery(&BOTH_OWNERS)?;
    let (mut first, mut second) = (r.client(b"first")?, r.client(b"second")?);
    let mut stranger = r.client(b"stranger")?;
    for _ in 0..2 {
        assert_eq!(
            r.item(&mut stranger, &read(ANONYMOUS, 0, 4))?,
            GRACE.0,
            "READ"
        );
        let write = write(ANONYMOUS, 0, 0, b"x")?;
        assert_eq!(r.item(&mut stranger, &write)?, GRACE.0, "WRITE");
        let size = truncate(ANONYMOUS, 1)?;
        assert_eq!(r.item(&mut stranger, &size)?, GRACE.0, "SETATTR size");
    }
    r.complete(&mut first)?;
    r.complete(&mut second)?;
    assert_eq!(r.item(&mut stranger, &read(ANONYMOUS, 0, 4))?, 0, "READ");
    assert_eq!(
        r.item(&mut stranger, &write(ANONYMOUS, 0, 2, b"x")?)?,
        0,
        "WRITE"
    );
    assert_eq!(
        r.item(&mut stranger, &truncate(ANONYMOUS, 1)?)?,
        0,
        "SETATTR size"
    );
    Ok(())
}

// RFC 8881 8.4.2.1: "the server must reject READ and WRITE operations and
// non-reclaim locking requests ... with an error of NFS4ERR_GRACE, unless it
// can guarantee that these may be done safely". Under an open reclaimed in
// this instance, and a lock reclaimed under it, no other client's reclaim can
// conflict that the open itself does not refuse, so a client that never comes
// back ("second") stops nothing already held. A mode change says who may
// reclaim, so it waits even with a size.
#[test]
fn io_under_a_reclaimed_open_runs_while_another_client_has_not_reclaimed() -> Result<()> {
    let r = recovery(&BOTH_OWNERS)?;
    let mut first = r.client(b"first")?;
    // Before its reclaim the old instance's stateid names nothing here.
    let foreign: Stateid = [1, 2, 3, 4];
    assert_eq!(
        r.item(&mut first, &read(foreign, 0, 4))?,
        GRACE.0,
        "unreclaimed"
    );
    let claim = open_claim(BOTH_ACCESS, 0, b"first", CLAIM_PREVIOUS)?;
    let reply = r.after.at(&mut first, Place::Child(ITEM), &claim)?;
    assert_eq!(reply.status, 0, "reclaim OPEN");
    let open = reply.stateid()?;
    let locked = r.after.at(
        &mut first,
        Place::Child(ITEM),
        &lock_new(open, b"l", WRITE_LT, 1, 0, 4)?,
    )?;
    assert_eq!(locked.status, 0, "reclaim LOCK");
    let lock = locked.stateid()?;
    for (under, name) in [(open, "open"), (lock, "lock")] {
        assert_eq!(
            r.item(&mut first, &write(under, 0, 0, b"x")?)?,
            0,
            "WRITE, {name}"
        );
        assert_eq!(r.item(&mut first, &read(under, 0, 4))?, 0, "READ, {name}");
        assert_eq!(r.item(&mut first, &truncate(under, 4)?)?, 0, "size, {name}");
    }
    assert_eq!(
        r.item(&mut first, &truncate_and_mode(open, 1, 0o600)?)?,
        GRACE.0,
        "size and mode"
    );
    assert_eq!(
        r.item(&mut first, &read(ANONYMOUS, 0, 4))?,
        GRACE.0,
        "anonymous"
    );
    assert_eq!(r.item(&mut first, &read(BYPASS, 0, 4))?, GRACE.0, "bypass");
    Ok(())
}

// RFC 8881 15.1.9.5: a reclaim that "has encountered a conflict" is
// RECLAIM_CONFLICT. OPEN lists it (Table 14). A conflicting share
// reservation between two reclaims is that conflict.
#[test]
fn an_open_reclaim_that_conflicts_with_a_reclaimed_open_is_reclaim_conflict() -> Result<()> {
    let r = recovery(&BOTH_OWNERS)?;
    let (mut first, mut second) = (r.client(b"first")?, r.client(b"second")?);
    let held = open_claim(BOTH_ACCESS, DENY_BOTH, b"first", CLAIM_PREVIOUS)?;
    assert_eq!(r.item(&mut first, &held)?, 0, "first reclaim");
    let clash = open_claim(READ_ACCESS, 0, b"second", CLAIM_PREVIOUS)?;
    assert_eq!(
        r.item(&mut second, &clash)?,
        RECLAIM_CONFLICT.0,
        "second reclaim"
    );
    // Outside grace the same overlap is an ordinary share denial (18.16.4).
    r.complete(&mut first)?;
    r.complete(&mut second)?;
    let ordinary = open_fh(READ_ACCESS, 0, b"second")?;
    assert_eq!(
        r.item(&mut second, &ordinary)?,
        SHARE_DENIED.0,
        "ordinary OPEN"
    );
    Ok(())
}

// RFC 8881 15.1.9.4: the server granted no delegation, so a claimed one
// "could not possibly have existed": RECLAIM_BAD. open_delegation_type4 is an
// XDR enum (RFC 4506 4.3): an undefined value is a decoding error.
#[test]
fn claiming_a_delegation_never_granted_is_reclaim_bad() -> Result<()> {
    let r = recovery(&BOTH_OWNERS)?;
    let mut first = r.client(b"first")?;
    let claim = |delegation| open_claim(READ_ACCESS, 0, b"first", &[0, 1, delegation]);
    for delegation in [DELEGATE_READ, DELEGATE_WRITE] {
        let got = r.item(&mut first, &claim(delegation)?)?;
        assert_eq!(got, RECLAIM_BAD.0, "delegation type {delegation}");
    }
    assert_eq!(
        r.item(&mut first, &claim(99)?)?,
        BAD_XDR.0,
        "undefined type"
    );
    // None is a valid reclaim afterwards: the refusals changed nothing.
    assert_eq!(r.item(&mut first, &claim(0)?)?, 0, "no delegation");
    Ok(())
}

// ST-H18. RFC 8881 9.11 and 18.16.3: CLAIM_PREVIOUS names the file by the
// current filehandle alone, so it needs one (15.2: NFS4ERR_NOFILEHANDLE) and
// it must be a file: a directory is NFS4ERR_ISDIR (an OPEN of a directory).
// The refusals leave the client's reclaim intact.
#[test]
fn a_reclaim_open_needs_the_file_as_the_current_filehandle() -> Result<()> {
    let r = recovery(&BOTH_OWNERS)?;
    let mut first = r.client(b"first")?;
    let claim = open_claim(READ_ACCESS, 0, b"first", CLAIM_PREVIOUS)?;
    assert_eq!(
        r.status(&mut first, Place::Nothing, &claim)?,
        NO_FH.0,
        "no filehandle"
    );
    assert_eq!(
        r.status(&mut first, Place::Root, &claim)?,
        ISDIR.0,
        "directory"
    );
    assert_eq!(r.item(&mut first, &claim)?, 0, "file");
    Ok(())
}

// RFC 8881 8.4.2.1 and 18.51.3: a client of the previous incarnation that
// completed recovery without state to reclaim still holds grace: a client that
// did reclaim gets GRACE for non-reclaim OPENs until it completes, and the
// client without published state cannot reclaim (NO_GRACE, 15.1.9.3).
#[test]
fn prior_completion_holds_grace_without_granting_reclaim() -> Result<()> {
    let r = recovery(&[
        (b"first", Before::Published),
        (b"next", Before::CompletedOnly),
    ])?;
    let mut first = r.client(b"first")?;
    let reclaim = open_claim(READ_ACCESS, 0, b"first", CLAIM_PREVIOUS)?;
    assert_eq!(r.item(&mut first, &reclaim)?, 0, "first reclaims");
    r.complete(&mut first)?;
    let ordinary = open_fh(READ_ACCESS, 0, b"first")?;
    assert_eq!(
        r.item(&mut first, &ordinary)?,
        GRACE.0,
        "ordinary OPEN waits for next"
    );
    let mut next = r.client(b"next")?;
    let stale = open_claim(READ_ACCESS, 0, b"next", CLAIM_PREVIOUS)?;
    assert_eq!(
        r.item(&mut next, &stale)?,
        NO_GRACE.0,
        "no published state to reclaim"
    );
    r.complete(&mut next)?;
    assert_eq!(r.item(&mut first, &ordinary)?, 0, "grace over");
    Ok(())
}

// RFC 8881 §15.1.9.2 and §8.4.2.1: while a reclaim is pending the lock table
// may be missing locks, so a test for a conflict cannot be answered: LOCKT
// "may" be refused with NFS4ERR_GRACE exactly as LOCK is, and is answered once
// every pending client completed.
#[test]
fn lockt_waits_for_the_grace_period_like_lock() -> Result<()> {
    let r = recovery(&BOTH_OWNERS)?;
    let (mut first, mut second) = (r.client(b"first")?, r.client(b"second")?);
    let mut stranger = r.client(b"stranger")?;
    let probe = lock_test(WRITE_LT, 0, 1, b"stranger")?;
    assert_eq!(r.item(&mut stranger, &probe)?, GRACE.0, "LOCKT in grace");
    r.complete(&mut first)?;
    r.complete(&mut second)?;
    assert_eq!(r.item(&mut stranger, &probe)?, 0, "LOCKT after grace");
    Ok(())
}

// RFC 8881 §15.1.9.5: a reclaim that "has encountered a conflict" is
// NFS4ERR_RECLAIM_CONFLICT, and LOCK lists it. Outside grace the same overlap
// is an ordinary denial (§18.10.4) that names the holder's range.
#[test]
fn a_lock_reclaim_that_conflicts_with_a_reclaimed_lock_is_reclaim_conflict() -> Result<()> {
    let r = recovery(&BOTH_OWNERS)?;
    let (mut first, mut second) = (r.client(b"first")?, r.client(b"second")?);
    let reclaim = |p: &mut Peer, owner: &[u8]| -> Result<Stateid> {
        let open = open_claim(BOTH_ACCESS, 0, owner, CLAIM_PREVIOUS)?;
        let reply = r.after.at(p, Place::Child(ITEM), &open)?;
        assert_eq!(reply.status, 0, "reclaim OPEN");
        reply.stateid()
    };
    let (a, b) = (
        reclaim(&mut first, b"first")?,
        reclaim(&mut second, b"second")?,
    );
    let held = lock_new(a, b"shared", WRITE_LT, 1, 0, 10)?;
    assert_eq!(r.item(&mut first, &held)?, 0, "first reclaims its lock");
    let clash = lock_new(b, b"shared", READ_LT, 1, 5, 1)?;
    assert_eq!(r.item(&mut second, &clash)?, RECLAIM_CONFLICT.0, "reclaim");
    r.complete(&mut first)?;
    r.complete(&mut second)?;
    let ordinary = lock_new(b, b"shared", READ_LT, 0, 5, 1)?;
    let denied = r.after.at(&mut second, Place::Child(ITEM), &ordinary)?;
    assert_eq!(denied.status, DENIED.0, "ordinary LOCK");
    let mut x = Input(&denied.results);
    x.take(8)?;
    assert_eq!((x.quad()?, x.quad()?), (0, 10), "the holder's range");
    Ok(())
}

// RFC 8881 §8.4.2.1: a client already eligible to reclaim stays so; its
// RECLAIM_COMPLETE (§18.51.3) changes nothing the book must record. The
// book's snapshot writer cannot create its temporary file here, so a
// completion that rewrote the record would fail.
#[test]
fn completing_an_already_eligible_client_rewrites_nothing() -> Result<()> {
    let r = recovery(&[(b"first", Before::Published)])?;
    let staging = r._before.root.join(".glidenfs-clients.tmp");
    if staging.try_exists()? {
        fs::remove_file(&staging)?;
    }
    fs::create_dir(&staging)?;
    let mut first = r.client(b"first")?;
    r.complete(&mut first)
}

// RFC 8881 §8.4.2.1: the server "SHOULD NOT" end the grace period before a
// time equal to the lease period, so a client of the previous instance that
// has not come back keeps its right to reclaim until a whole lease has passed.
#[test]
fn grace_lasts_at_least_one_lease_period() -> Result<()> {
    let r = recovery(&[(b"first", Before::Published)])?;
    // State's clock starts with this instance, so it is at 0.
    r.after.export.core.freeze_for_test();
    let lease = u64::from(crate::lease::LEASE_SECONDS);
    let mut stranger = r.client(b"stranger")?;
    r.complete(&mut stranger)?;
    let open = open_fh(READ_ACCESS, 0, b"stranger")?;
    r.after.export.core.run_to_for_test(lease - 1);
    let mut late = r.client(b"late")?;
    r.complete(&mut late)?;
    assert_eq!(r.item(&mut late, &open)?, GRACE.0, "inside the lease");
    // Past the lease the missing client is given up, and others are served.
    r.after.export.core.run_to_for_test(2 * lease);
    let mut new = r.client(b"new")?;
    r.complete(&mut new)?;
    assert_eq!(r.item(&mut new, &open)?, 0, "grace over");
    Ok(())
}

/// One start over `disk` under its own identity settings, or those after
/// `change`, through the server's own recovery set-up.
pub(super) fn started(disk: &Ext4, change: impl FnOnce(&mut Policy)) -> Result<Fixture> {
    let mut volume = disk.attach()?;
    let mut policy = volume.policy().clone();
    change(&mut policy);
    volume.act_under(policy);
    volume.configure_recovery(b"scope")?;
    let members = crate::testing::members();
    let start = Start {
        token: None,
        security: b"scope",
        members: &members,
    };
    let export = Export::new(volume, crate::export::REPLAY_BYTES, start)?;
    // No root of its own: what it serves outlives it, for the next start.
    Ok(Fixture {
        root: PathBuf::new(),
        export: export.into(),
        disk: None,
    })
}

// RFC 8881 §8.4.3: what a client held was held as the ids the export then acted
// with. A start under other identity settings, for the same principals, serves,
// has the old record off the disk before anyone is answered, and answers its
// reclaim NFS4ERR_NO_GRACE. A start under the same settings keeps it.
#[test]
fn changed_identity_settings_drop_the_records() -> Result<()> {
    let squash = |policy: &mut Policy| policy.root_squash = true;
    let identity = |policy: &mut Policy| {
        policy.forced = Some(Credentials {
            uid: 1000,
            gid: 1000,
            groups: Vec::new(),
        });
    };
    let changes: [&dyn Fn(&mut Policy); 2] = [&squash, &identity];
    for change in changes {
        let disk = Ext4::new()?;
        fs::write(disk.export().join("item"), b"data")?;
        // The server's own files are beside the tree it serves.
        let records = disk.export().with_file_name(".glidenfs-clients");

        let before = started(&disk, |_| {})?;
        let (session, _) = before.owned_session(b"first", 256, 8192, 256)?;
        let mut peer = Peer { session, serial: 0 };
        let mut done = Output::default();
        done.words(&[OP_RECLAIM_COMPLETE, 0]);
        assert_eq!(before.at(&mut peer, Place::Nothing, &done)?.status, 0);
        let open = open_named(1, 0, b"first", &[0, 0], b"item")?;
        assert_eq!(before.at(&mut peer, Place::Root, &open)?.status, 0);
        drop(before);
        let held = fs::read(&records)?;

        drop(started(&disk, |_| {})?);
        assert_eq!(fs::read(&records)?, held, "an unchanged start wrote");

        let after = started(&disk, |policy| change(policy))?;
        // Version, terms, epoch and tag: a snapshot of no record.
        assert_eq!(
            fs::read(&records)?.len(),
            8 + 32 + 8 + 32,
            "a record stayed"
        );
        let (session, _) = after.owned_session(b"first", 256, 8192, 256)?;
        let mut back = Peer { session, serial: 0 };
        let reclaim = open_claim(READ_ACCESS, 0, b"first", CLAIM_PREVIOUS)?;
        assert_eq!(
            after.at(&mut back, Place::Child(ITEM), &reclaim)?.status,
            NO_GRACE.0
        );
    }
    Ok(())
}

// G-15. RFC 8881 18.51.3: "Once a RECLAIM_COMPLETE is done, there can be no
// further reclaim operations for locks"; "If these are attempted, will return
// NFS4ERR_NO_GRACE". Grace is still running here (another client has not
// completed), so only the client's own RECLAIM_COMPLETE refuses them.
#[test]
fn g_15_a_reclaim_after_the_clients_own_reclaim_complete_is_no_grace() -> Result<()> {
    let r = recovery(&BOTH_OWNERS)?;
    let mut first = r.client(b"first")?;
    let claim = open_claim(BOTH_ACCESS, 0, b"first", CLAIM_PREVIOUS)?;
    let reply = r.after.at(&mut first, Place::Child(ITEM), &claim)?;
    assert_eq!(reply.status, 0, "reclaim OPEN");
    let open = reply.stateid()?;
    r.complete(&mut first)?;
    assert_eq!(r.item(&mut first, &claim)?, NO_GRACE.0, "OPEN");
    let lock = lock_new(open, b"l", WRITE_LT, 1, 0, 4)?;
    assert_eq!(r.item(&mut first, &lock)?, NO_GRACE.0, "LOCK");
    Ok(())
}

// LK-56. RFC 8881 15.1.9.4: RECLAIM_BAD is for a reclaim the server can tell
// "does not match" what it saved, and 8.4.3 lets a server keep only enough to
// decide which clients may reclaim, so a byte-range lock the client never held
// may be refused (NO_GRACE, RECLAIM_BAD, RECLAIM_CONFLICT) or granted. A
// granted one excludes others like any lock; a refused one does not.
#[test]
fn lk_56_a_reclaim_of_a_lock_never_granted_is_refused_or_held_whole() -> Result<()> {
    let r = recovery(&BOTH_OWNERS)?;
    let (mut first, mut second) = (r.client(b"first")?, r.client(b"second")?);
    let claim = open_claim(BOTH_ACCESS, 0, b"first", CLAIM_PREVIOUS)?;
    let reply = r.after.at(&mut first, Place::Child(ITEM), &claim)?;
    assert_eq!(reply.status, 0, "reclaim OPEN");
    let lock = lock_new(reply.stateid()?, b"never", WRITE_LT, 1, 2, 1)?;
    let got = r.item(&mut first, &lock)?;
    assert!(
        [0, NO_GRACE.0, RECLAIM_BAD.0, RECLAIM_CONFLICT.0].contains(&got),
        "{got}"
    );
    r.complete(&mut first)?;
    r.complete(&mut second)?;
    let probe = lock_test(WRITE_LT, 2, 1, b"other")?;
    let want = if got == 0 { DENIED.0 } else { 0 };
    assert_eq!(r.item(&mut second, &probe)?, want, "after reclaim {got}");
    Ok(())
}

// S-06. RFC 8881 8.4.2.1 requires GRACE for READ, WRITE and non-reclaim
// locking; SETATTR of mode or time is none of those, and 15.2 lets it answer
// GRACE. So each is done or is GRACE with nothing changed, and is done once
// every pending client completed.
#[test]
fn s_06_setattr_of_mode_and_time_in_grace_is_done_or_grace_and_unchanged() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let r = recovery(&BOTH_OWNERS)?;
    let (mut first, mut second) = (r.client(b"first")?, r.client(b"second")?);
    let mut stranger = r.client(b"stranger")?;
    let path = r.after.root.join("item");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    // Mode (attribute 33) and time_modify_set (54, SET_TO_SERVER_TIME4).
    let mode = |bits: u32| -> Result<Output> {
        let mut a = Output::default();
        a.word(OP_SETATTR);
        a.words(&ANONYMOUS);
        a.words(&[2, 0, 1 << 1]);
        a.opaque(&bits.to_be_bytes())?;
        Ok(a)
    };
    let mut time = Output::default();
    time.word(OP_SETATTR);
    time.words(&ANONYMOUS);
    time.words(&[2, 0, 1 << 22]);
    time.opaque(&0_u32.to_be_bytes())?;
    let got = r.item(&mut stranger, &mode(0o600)?)?;
    assert!(got == 0 || got == GRACE.0, "mode: {got}");
    let now = fs::metadata(&path)?.permissions().mode() & 0o777;
    assert_eq!(now, if got == 0 { 0o600 } else { 0o644 });
    let before = fs::metadata(&path)?.modified()?;
    let got = r.item(&mut stranger, &time)?;
    assert!(got == 0 || got == GRACE.0, "time: {got}");
    if got == GRACE.0 {
        assert_eq!(fs::metadata(&path)?.modified()?, before);
    }
    r.complete(&mut first)?;
    r.complete(&mut second)?;
    assert_eq!(r.item(&mut stranger, &mode(0o640)?)?, 0, "mode after");
    assert_eq!(r.item(&mut stranger, &time)?, 0, "time after");
    Ok(())
}
