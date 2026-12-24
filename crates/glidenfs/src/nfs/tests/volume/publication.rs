//! The recovery records against the real file code (`volume::records`), with a
//! write made to fail: a directory in the staging name's place. What a restart
//! would find is read back from disk.
use super::*;
use crate::{
    nfs::tests::principals::{Who, who},
    status::{GRACE, IO, NO_GRACE},
    volume::records::{LIMIT, Records},
};
use glidenfs_kernels::grace::Kind;

const ITEM: &[u8] = b"item";
const KEY: [u8; 32] = [7; 32];
/// Longer than any step takes when nothing blocks it.
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// The directory the records live in, outliving the servers started on it.
struct Book(Fixture);

impl Book {
    fn new() -> Result<Self> {
        Ok(Self(Fixture::new()?))
    }

    /// A server started now over the records, its clock stopped at 0: grace
    /// ends one lease later.
    fn boot(&self) -> Result<Fixture> {
        let mut f = Fixture::new()?;
        fs::write(f.root.join("item"), b"keep these bytes")?;
        f.export.recover_from(&self.0.root)?;
        f.export.core.freeze_for_test();
        Ok(f)
    }

    fn on_disk(&self) -> Result<Vec<(Vec<u8>, u64, Kind)>> {
        let records = Records::load(&std::fs::File::open(&self.0.root)?, KEY, KEY, |epoch| {
            Ok(epoch.unwrap_or(0))
        })?;
        let mut found: Vec<_> = records
            .recovery(0)
            .records
            .into_iter()
            .map(|r| (r.owner, r.verifier, r.kind))
            .collect();
        found.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(found)
    }

    /// Every later write of the records fails, until `clear`.
    fn obstruct(&self) -> Result<()> {
        obstruct(&self.0.root.join(".glidenfs-clients.tmp"))?;
        Ok(())
    }

    fn clear(&self) -> Result<()> {
        fs::remove_dir(self.0.root.join(".glidenfs-clients.tmp"))?;
        Ok(())
    }

    /// A previous instance on which `owner` held state.
    fn held_by(&self, owner: &[u8]) -> Result<()> {
        let f = self.boot()?;
        let mut p = client(&f, owner)?;
        assert_eq!(complete(&f, &mut p)?, 0);
        assert_eq!(open(&f, &mut p, owner)?, 0);
        Ok(())
    }
}

fn client(f: &Fixture, owner: &[u8]) -> Result<Peer> {
    let (session, _) = f.owned_session(owner, 256, 8192, 256)?;
    Ok(Peer { session, serial: 0 })
}

fn complete(f: &Fixture, p: &mut Peer) -> Result<u32> {
    let mut op = Output::default();
    op.words(&[58, 0]);
    Ok(f.at(p, Place::Nothing, &op)?.status)
}

fn open(f: &Fixture, p: &mut Peer, owner: &[u8]) -> Result<u32> {
    let op = open_named(1, 0, owner, &[0, 0], ITEM)?;
    Ok(f.at(p, Place::Root, &op)?.status)
}

fn reclaim(f: &Fixture, p: &mut Peer, owner: &[u8]) -> Result<u32> {
    let op = open_claim(1, 0, owner, CLAIM_PREVIOUS)?;
    Ok(f.at(p, Place::Child(ITEM), &op)?.status)
}

// §8.4.3: a record is on disk before the state it allows. When it cannot be
// written, the OPEN fails visibly and changes nothing: no file made, no bytes
// truncated, no state held.
#[test]
fn failed_enrollment_leaves_existing_bytes_and_new_names_untouched() -> Result<()> {
    // GUARDED create of a new name; UNCHECKED truncation of an existing one.
    for (how, name) in [
        (&[1, 1, 0, 0, 0][..], b"new".as_slice()),
        (&[1, 0, 1, 16, 8, 0, 0, 0][..], ITEM),
    ] {
        let book = Book::new()?;
        let f = book.boot()?;
        let (session, id) = f.owned_session(b"first", 256, 8192, 256)?;
        let mut p = Peer { session, serial: 0 };
        assert_eq!(complete(&f, &mut p)?, 0);
        let before = book.on_disk()?;
        book.obstruct()?;
        let op = open_named(3, 0, b"writer", how, name)?;
        assert_eq!(f.at(&mut p, Place::Root, &op)?.status, IO.0);
        assert!(!f.export.has_state(id));
        assert!(!f.root.join("new").try_exists()?);
        assert_eq!(fs::read(f.root.join("item"))?, b"keep these bytes");
        assert_eq!(book.on_disk()?, before);
    }
    Ok(())
}

// §18.51.3: a completion that cannot be recorded is not reported as done, and
// the export reports no success afterwards.
#[test]
fn failed_completion_is_never_reported_to_the_session() -> Result<()> {
    let book = Book::new()?;
    let f = book.boot()?;
    let mut p = client(&f, b"first")?;
    let before = book.on_disk()?;
    book.obstruct()?;
    let first = complete(&f, &mut p)?;
    assert_ne!(first, 0);
    assert_ne!(complete(&f, &mut p)?, crate::status::COMPLETE_ALREADY.0);
    assert_ne!(open(&f, &mut p, b"first")?, 0);
    book.clear()?;
    assert_ne!(complete(&f, &mut p)?, 0, "the book stays failed");
    assert_eq!(book.on_disk()?, before);
    Ok(())
}

// §18.36.4: a confirmation that fails changes no client record.
#[test]
fn failed_confirmation_leaves_the_previous_incarnation_enrolled() -> Result<()> {
    let book = Book::new()?;
    book.held_by(b"first")?;
    let before = book.on_disk()?;
    assert_eq!(before.len(), 1);
    let f = book.boot()?;
    let mut by: Who = who("alice");
    book.obstruct()?;
    // Same owner, new verifier: confirming replaces the old record.
    let (status, id) = f.exchange_as(&mut by, b"first", 2, 0)?;
    assert_eq!(status, 0);
    assert_ne!(f.create_as(&mut by, id, 1)?.0, 0);
    assert_eq!(book.on_disk()?, before);
    Ok(())
}

// §8.4.2.1: the clients that did not come back lose the right to, on disk,
// before anyone is granted what they held.
#[test]
fn deadline_withdraws_clients_before_new_grants() -> Result<()> {
    let book = Book::new()?;
    book.held_by(b"first")?;
    let f = book.boot()?;
    let mut new = client(&f, b"new")?;
    assert_eq!(complete(&f, &mut new)?, 0);
    assert_eq!(open(&f, &mut new, b"new")?, GRACE.0);
    f.export
        .core
        .run_to_for_test(u64::from(crate::lease::LEASE_SECONDS) + 1);
    let mut late = client(&f, b"late")?;
    assert_eq!(complete(&f, &mut late)?, 0);
    let gone = book_owner(&book, b"first")?;
    assert!(book.on_disk()?.iter().all(|r| r.0 != gone));
    assert_eq!(open(&f, &mut late, b"late")?, 0);
    Ok(())
}

fn book_owner(book: &Book, co_ownerid: &[u8]) -> Result<Vec<u8>> {
    let records = Records::load(&std::fs::File::open(&book.0.root)?, KEY, KEY, |epoch| {
        Ok(epoch.unwrap_or(0))
    })?;
    Ok(records.owner(co_ownerid))
}

// §8.4.2.1: a withdrawal that cannot be written stops every later grant, and
// the records on disk stay as they were.
#[test]
fn failed_publication_stops_grants_and_preserves_last_snapshot() -> Result<()> {
    let book = Book::new()?;
    book.held_by(b"first")?;
    let f = book.boot()?;
    let mut next = client(&f, b"next")?;
    assert_eq!(complete(&f, &mut next)?, 0);
    let before = book.on_disk()?;
    assert_eq!(before.len(), 2);
    book.obstruct()?;
    // Grace gives up on the absent client, and cannot say so on disk.
    f.export
        .core
        .run_to_for_test(u64::from(crate::lease::LEASE_SECONDS) + 1);
    book.clear()?;
    assert_ne!(open(&f, &mut next, b"next")?, 0);
    assert_eq!(book.on_disk()?, before);
    Ok(())
}

// §8.4.2.1: reclaims that make progress extend grace, but not for ever: it
// ends at the latest two leases after the start.
#[test]
fn progress_extends_recovery_but_cannot_hold_it_indefinitely() -> Result<()> {
    let lease = u64::from(crate::lease::LEASE_SECONDS) + 1;
    let book = Book::new()?;
    {
        let f = book.boot()?;
        for owner in [b"first".as_slice(), b"second", b"third"] {
            let mut p = client(&f, owner)?;
            assert_eq!(complete(&f, &mut p)?, 0);
            assert_eq!(open(&f, &mut p, owner)?, 0);
        }
    }
    let f = book.boot()?;
    let mut first = client(&f, b"first")?;
    let mut second = client(&f, b"second")?;
    // In grace's last second a reclaim buys another for the next one.
    f.export.core.run_to_for_test(lease - 1);
    let mut alive = Output::default();
    alive.word(10); // GETFH: the second client is heard from.
    assert_eq!(f.at(&mut second, Place::Pseudo, &alive)?.status, 0);
    assert_eq!(reclaim(&f, &mut first, b"first")?, 0);
    f.export.core.run_to_for_test(lease);
    assert_eq!(reclaim(&f, &mut second, b"second")?, 0, "extended");
    f.export.core.run_to_for_test(2 * lease);
    let mut third = client(&f, b"third")?;
    assert_eq!(reclaim(&f, &mut third, b"third")?, NO_GRACE.0);
    Ok(())
}

// §8.4.3: a book full of records grace still waits for delays a new client
// without losing a record, and takes it once there is room.
#[test]
fn full_snapshot_delays_new_clients_without_losing_prior_records() -> Result<()> {
    let book = Book::new()?;
    {
        let mut records = Records::load(&std::fs::File::open(&book.0.root)?, KEY, KEY, |epoch| {
            Ok(epoch.unwrap_or(0))
        })?;
        for n in 0..LIMIT {
            let owner = records.owner(&n.to_be_bytes());
            records
                .record(&owner, 1, Some(Kind::Eligible))
                .map_err(|_| BAD_XDR)?;
        }
    }
    let before = book.on_disk()?;
    assert_eq!(before.len(), LIMIT);
    let f = book.boot()?;
    assert_eq!(client(&f, b"next").err(), Some(crate::status::DELAY));
    assert_eq!(book.on_disk()?, before);
    // Grace over, the absent clients' records go and there is room.
    for second in 0..=LIMIT as u64 {
        f.export
            .core
            .run_to_for_test(u64::from(crate::lease::LEASE_SECONDS) + 1 + second);
    }
    let mut after = client(&f, b"after")?;
    assert_eq!(complete(&f, &mut after)?, 0);
    Ok(())
}

// RFC 8881 §15.1.1.3: "The client should wait and then try the request with a
// new slot and sequence value." A Linux client waits 15 s for that on
// SEQUENCE, so a live client's requests beside the write of its own record are
// run: none of them is answered DELAY.
#[test]
fn requests_beside_a_first_opens_record_write_are_not_delayed() -> Result<()> {
    const BESIDE: u32 = 4;
    let book = Book::new()?;
    let f = book.boot()?;
    let mut arg = Output::default();
    arg.quad(1);
    arg.opaque(b"first")?;
    arg.words(&[0, 0, 0]);
    let mut reply = Output::default();
    f.export.exchange(&arg.0, &mut reply)?;
    let client = Input(&reply.0).quad()?;
    let mut arg = Output::default();
    arg.quad(client);
    arg.words(&[1, 0]);
    for _ in 0..2 {
        // Five slots: the OPEN's and one for each request beside it.
        arg.words(&[0, 8192, 8192, 256, 16, BESIDE + 1, 0]);
    }
    arg.words(&[0, 0]);
    let mut reply = Output::default();
    f.export
        .create_session(&arg.0, &mut reply, &mut Bindings::default())?;
    let session: [u8; 16] = Input(&reply.0).fixed()?;
    let mut p = Peer { session, serial: 0 };
    assert_eq!(complete(&f, &mut p)?, 0);

    let (writing, written) = std::sync::mpsc::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let statuses = std::thread::scope(|scope| -> Result<Vec<u32>> {
        let f = &f;
        let beside = scope.spawn(move || -> Result<Vec<u32>> {
            written.recv_timeout(DEADLINE).map_err(|_| BAD_XDR)?;
            let statuses = (1..=BESIDE)
                .map(|slot| {
                    let mut call = Output::default();
                    call.words(&[0, 1, 1, 53]);
                    call.0.extend_from_slice(&session);
                    call.words(&[1, slot, BESIDE, 0]);
                    let mut reply = Output::default();
                    compound(
                        &mut Input(&call.0),
                        &mut reply,
                        &f.export,
                        &mut Call::new(call.0.len() + 64, &mut Bindings::default()),
                    )?;
                    Input(&reply.0).word()
                })
                .collect();
            release.send(()).map_err(|_| BAD_XDR)?;
            statuses
        });
        let _armed = crate::seam::arm_before_record(move || {
            writing.send(()).ok();
            released.recv_timeout(DEADLINE).ok();
        });
        assert_eq!(open(f, &mut p, b"first")?, 0);
        beside.join().map_err(|_| BAD_XDR)?
    })?;
    assert_eq!(statuses, [0; BESIDE as usize]);
    Ok(())
}

/// Put a directory where the staging file is, or would be made.
fn obstruct(path: &std::path::Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => fs::create_dir(path),
    }
}
