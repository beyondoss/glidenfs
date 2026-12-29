//! One process serves every volume, so a panic in a request ends that volume
//! only: nothing more of it is answered or saved, another volume is served
//! as before, and a reopen reads the disk. RFC 8881 §8.4.2.1: after it a
//! client reclaims its state in a grace period, as after a restart.
use super::{reclaim::started, *};
use crate::{
    seam,
    status::{GRACE, OK},
    sync::lock,
    volume::ext4::Ext4,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

const ITEM: &[u8] = b"item";
const BOTH: u32 = 3;
const UNSTABLE: u32 = 0;
const FILE_SYNC: u32 = 2;
const OP_RECLAIM_COMPLETE: u32 = 58;
const SYNCED: &[u8] = b"written stable;";
const COMMITTED: &[u8] = b"and committed";

fn boom() -> ! {
    std::panic::resume_unwind(Box::new("planted"))
}

/// One served volume and a client that has acknowledged data on it.
struct Served {
    f: Fixture,
    peer: Peer,
    open: Stateid,
}

fn served(disk: &Ext4) -> Result<Served> {
    std::fs::write(disk.export().join("item"), b"")?;
    let mut f = started(disk, |_| {})?;
    f.export.lend()?;
    let (session, _) = f.owned_session(b"first", 256, 8192, 8192)?;
    let mut peer = Peer { session, serial: 0 };
    let mut done = Output::default();
    done.words(&[OP_RECLAIM_COMPLETE, 0]);
    assert_eq!(f.at(&mut peer, Place::Nothing, &done)?.status, OK.0);
    let claim = open_named(BOTH, 0, b"first", &[0, 0], ITEM)?;
    let reply = f.at(&mut peer, Place::Root, &claim)?;
    assert_eq!(reply.status, OK.0);
    let open = reply.stateid()?;
    let stable = write(open, 0, FILE_SYNC, SYNCED)?;
    assert_eq!(f.on(&mut peer, ITEM, &stable)?.status, OK.0);
    let at = u64::try_from(SYNCED.len()).unwrap_or_default();
    let unstable = write(open, at, UNSTABLE, COMMITTED)?;
    assert_eq!(f.on(&mut peer, ITEM, &unstable)?.status, OK.0);
    assert_eq!(f.on(&mut peer, ITEM, &commit())?.status, OK.0);
    Ok(Served { f, peer, open })
}

/// Where the planted panic lands.
#[derive(Clone, Copy, Debug)]
enum Plant {
    /// Between two operations of a COMPOUND.
    BetweenOperations,
    /// While the recovery records are half written, under their lock.
    Records,
    /// Under State's lock: what it holds is half changed.
    State,
    /// In disk work that holds an object's lock.
    Setattr,
    /// In an owners call, under the table's lock.
    Owners,
}

/// Run one request of `volume` in which `plant` panics: nothing is answered.
fn planted(volume: &mut Served, plant: Plant) -> bool {
    let Served { f, peer, open } = volume;
    let fence = Arc::clone(&f.export.fence);
    match plant {
        Plant::BetweenOperations => {
            let _armed = seam::arm(0, || boom());
            let again = write(*open, 0, FILE_SYNC, SYNCED);
            fence
                .run("compound", || f.on(peer, ITEM, &again?).map(drop))
                .is_none()
        }
        Plant::Records => {
            let _armed = seam::arm_before_record(|| boom());
            fence
                .run("compound", || {
                    // A client's first OPEN puts its record on disk.
                    let mut new = f.caller(true)?;
                    let claim = open_named(1, 0, b"new", &[0, 0], ITEM)?;
                    f.at(&mut new, Place::Root, &claim).map(drop)
                })
                .is_none()
        }
        Plant::State => fence
            .run("tick", || f.export.core.state_for_test(|_| boom()))
            .is_none_or(|()| false),
        Plant::Setattr => {
            let _armed = seam::arm_under_setattr_lock(|| boom());
            let cut = truncate(*open, 0);
            fence
                .run("compound", || f.on(peer, ITEM, &cut?).map(drop))
                .is_none()
        }
        Plant::Owners => fence
            .run("owners", || {
                let owners = f.export.owners.as_deref();
                let _table = owners.map(|owners| lock(&owners.table));
                boom()
            })
            .is_none_or(|()| false),
    }
}

/// The volume's acknowledged data, read by its client after a reclaim; a new
/// client waits out the grace period.
fn reclaimed(disk: &Ext4) -> Result<()> {
    let f = started(disk, |_| {})?;
    let (session, _) = f.owned_session(b"first", 256, 8192, 8192)?;
    let mut peer = Peer { session, serial: 0 };
    let claim = open_claim(BOTH, 0, b"first", CLAIM_PREVIOUS)?;
    let reply = f.at(&mut peer, Place::Child(ITEM), &claim)?;
    assert_eq!(reply.status, OK.0, "reclaim");
    let data = f.on(&mut peer, ITEM, &read(reply.stateid()?, 0, 1024))?;
    assert_eq!(data.status, OK.0);
    let mut x = Input(&data.body);
    x.word()?;
    assert_eq!(x.opaque(1024)?, [SYNCED, COMMITTED].concat());
    let mut new = f.caller(true)?;
    let claim = open_named(1, 0, b"new", &[0, 0], ITEM)?;
    assert_eq!(f.at(&mut new, Place::Root, &claim)?.status, GRACE.0);
    Ok(())
}

#[test]
fn a_panic_ends_its_volume_alone_and_loses_nothing_acknowledged() -> Result<()> {
    for plant in [
        Plant::BetweenOperations,
        Plant::Records,
        Plant::State,
        Plant::Setattr,
        Plant::Owners,
    ] {
        let (disk, other_disk) = (Ext4::new()?, Ext4::new()?);
        let (mut volume, mut other) = (served(&disk)?, served(&other_disk)?);
        let told = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&told);
        volume.f.export.fence.on_trip(move || {
            count.fetch_add(1, Ordering::SeqCst);
        });

        assert!(planted(&mut volume, plant), "{plant:?} was answered");
        assert_eq!(told.load(Ordering::SeqCst), 1, "{plant:?}");
        let export = &volume.f.export;
        assert_eq!(export.fence.run("compound", || ()), None, "{plant:?}");
        assert!(export.save()?.is_none(), "{plant:?} saved its memory");
        export.drain()?;
        // A request already past the fence is refused or has its reply
        // dropped; it never ends the process.
        let again = write(volume.open, 0, FILE_SYNC, SYNCED)?;
        let _ = volume.f.on(&mut volume.peer, ITEM, &again);

        let fence = Arc::clone(&other.f.export.fence);
        let served = fence.run("compound", || {
            other.f.on(&mut other.peer, ITEM, &commit())
        });
        assert_eq!(served.transpose()?.map(|reply| reply.status), Some(OK.0));

        drop(volume);
        reclaimed(&disk)?;
    }
    Ok(())
}
