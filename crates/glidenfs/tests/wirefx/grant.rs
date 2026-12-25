//! A restart under a changed grant (RFC 8881 §8.4.2.1, §8.4.3): a client the
//! grant still admits keeps its record and reclaims, one it no longer admits
//! has none, and grace waits only for those that kept one.
use crate::{
    grace::{BOTH, DENY_NONE, lock_reclaim, open_claim_fh, open_now, reclaim, reclaim_complete},
    launched::{Folder, LO, Launched, signal},
    launcher::folders,
    ops::{Out, granted, lock_new},
    rfc,
    server::{SHORT_LEASE, Server, Turn, fresh_root},
    wire::{Boot, Client, How, Res, StateId, fail, nfs},
};
use std::{
    net::Ipv4Addr,
    os::unix::fs::MetadataExt,
    path::Path,
    time::{Duration, Instant},
};

const OTHER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);
const ONE_PEER: &str = "127.0.0.1";
const TWO_PEERS: &str = "127.0.0.1,127.0.0.3";

const READ_LT: u32 = 1;
const WRITE_LT: u32 = 2;
const READ: u32 = 1;
const DENY_WRITE: u32 = 2;
/// The bytes every lock here covers.
const SPAN: (u32, u64, u64) = (WRITE_LT, 0, 10);

/// The snapshot without records: version, terms, epoch and tag.
const EMPTY_FILE: u64 = 8 + 32 + 8 + 32;
/// One record: the client, its kind and its principal.
const RECORD: u64 = 32 + 1 + 32;

/// Client `owner` of the export on `port`, from `source`, as it comes back
/// after a restart (`reclaiming`) or as it first joins.
fn join(
    port: u16,
    root: &Path,
    owner: &[u8],
    source: Option<Ipv4Addr>,
    reclaiming: bool,
) -> Res<Client> {
    let boot = Boot {
        at: Some((port, root.to_path_buf())),
        source,
        verifier: Some(1),
        reclaiming,
        abandon: true,
        ..Boot::default()
    };
    Client::join(2, owner, &boot)
}

/// A file `client` holds open, denying writers, and locked over [`SPAN`].
fn hold(client: &mut Client, name: &[u8]) -> Res<Vec<u8>> {
    let open = client.open(BOTH, DENY_WRITE, b"o", How::Create(name))?;
    granted(lock_new(client, &open.fh, open.id, SPAN, b"l"))?;
    Ok(open.fh)
}

/// The open and the lock [`hold`] took, reclaimed.
fn take_back(client: &mut Client, fh: &[u8]) -> Res<()> {
    let (status, open) = reclaim(client, fh, (BOTH, DENY_WRITE), b"o")?;
    let Some(open) = open else {
        return fail(format!("the OPEN reclaim answered {status}"));
    };
    match lock_reclaim(client, fh, open, SPAN, b"l")? {
        Out::Granted(_) => Ok(()),
        other => fail(format!("the LOCK reclaim answered {other:?}")),
    }
}

/// The records on disk under `root`: which file, and what it holds.
fn on_disk(root: &Path) -> Res<(u64, Vec<u8>)> {
    let path = root.join(".glidenfs-clients");
    let ino = std::fs::metadata(&path).map_err(|e| e.to_string())?.ino();
    Ok((ino, std::fs::read(path).map_err(|e| e.to_string())?))
}

fn records(root: &Path) -> Res<u64> {
    let len = on_disk(root)?.1.len() as u64;
    let body = len.checked_sub(EMPTY_FILE).ok_or("a short snapshot")?;
    assert_eq!(body % RECORD, 0, "a snapshot of {len} bytes");
    Ok(body / RECORD)
}

/// `ADD` the folder on the loopback path for `peers`.
fn add(server: &mut Launched, folder: &Folder, peers: &str) -> Res<()> {
    let root = folder.root.display();
    let ready = format!("READY {LO} {}", folder.port);
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        server.tell(&format!("ADD {LO} {} {root} {peers} direct", folder.port))?;
        let line = server.line()?;
        if line == ready {
            return Ok(());
        }
        // A killed server's process may hold the address a moment longer.
        assert_eq!(line, format!("REFUSED ADD {LO} {} listen", folder.port));
        assert!(Instant::now() < end, "the address was never let go");
        std::thread::sleep(Duration::from_millis(20));
    }
}

// A peer is added and the server is killed with it. The first peer reclaims
// its open and its lock; the new one has nothing to reclaim, waits out only
// the first one's reclaim, and then meets both.
#[test]
fn a_peer_added_after_a_crash_leaves_the_first_its_state() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("grant-added", 1)?;
    let folder = folders.first().ok_or("no folder")?;
    let flags = ["--recovery", "--attested"];
    let mut server = Launched::with_flags(1, &flags, &[])?;
    server.expect("READY")?;
    add(&mut server, folder, ONE_PEER)?;
    let mut a = join(folder.port, &folder.root, b"a", None, false)?;
    let fh = hold(&mut a, b"held")?;
    drop(a);
    signal(server.child.id(), rustix::process::Signal::KILL)?;
    server.exit()?;

    let mut server = Launched::with_flags(1, &flags, &[])?;
    server.expect("READY")?;
    add(&mut server, folder, TWO_PEERS)?;
    let mut a = join(folder.port, &folder.root, b"a", None, true)?;
    let mut b = join(folder.port, &folder.root, b"b", Some(OTHER), true)?;
    assert_eq!(reclaim_complete(&mut b)?, nfs::OK);
    let early = open_now(&mut b, &fh, (READ, DENY_NONE), b"b")?;
    assert_eq!(early, rfc::GRACE, "grace did not wait for the first peer");
    take_back(&mut a, &fh)?;
    assert_eq!(reclaim_complete(&mut a)?, nfs::OK);
    let writer = open_now(&mut b, &fh, (BOTH, DENY_NONE), b"w")?;
    assert_eq!(writer, rfc::SHARE_DENIED);
    let reader = open_to_read(&mut b, &fh)?;
    // A read lock: a write lock needs an open for writing (§18.10.3).
    let lock = lock_new(&mut b, &fh, reader, (READ_LT, SPAN.1, SPAN.2), b"lb")?;
    assert!(matches!(lock, Out::Denied { .. }), "{lock:?}");
    Ok(())
}

/// A read OPEN, the one a holder that denies writers lets in.
fn open_to_read(client: &mut Client, fh: &[u8]) -> Res<StateId> {
    let (status, open) = open_claim_fh(client, fh, (READ, DENY_NONE), b"r")?;
    open.ok_or_else(|| format!("the read OPEN answered {status}"))
}

// A start under the same grant writes nothing. A removed peer's record is off
// the disk before the server answers anyone, so the grant that adds the peer
// back gives it nothing to reclaim and nobody waits for it.
#[test]
fn a_removed_peer_has_no_record_when_it_is_added_back() -> Res<()> {
    let _turn = Turn::real_lease();
    let root = fresh_root("grant-removed", true)?;
    let server = Server::attesting(root.clone(), TWO_PEERS)?;
    let port = server.port(0)?;
    let mut a = join(port, &root, b"a", None, false)?;
    let mut b = join(port, &root, b"b", Some(OTHER), false)?;
    let held_a = hold(&mut a, b"held")?;
    let held_b = hold(&mut b, b"held")?;
    drop((a, b));
    assert_eq!(records(&root)?, 2);

    let written = on_disk(&root)?;
    let server = server.restart()?;
    assert_eq!(on_disk(&root)?, written, "an ordinary start wrote");
    let server = server.restart_attesting(ONE_PEER)?;
    assert_eq!(records(&root)?, 1);
    let server = server.restart_attesting(TWO_PEERS)?;
    let port = server.port(0)?;
    let mut a = join(port, &root, b"a", None, true)?;
    let mut b = join(port, &root, b"b", Some(OTHER), true)?;
    let (status, _) = reclaim(&mut b, &held_b, (BOTH, DENY_WRITE), b"o")?;
    assert_eq!(status, rfc::NO_GRACE, "the removed peer reclaimed");
    take_back(&mut a, &held_a)?;
    assert_eq!(reclaim_complete(&mut a)?, nfs::OK);
    // B's lock is gone and grace did not wait for B.
    let (status, open) = open_claim_fh(&mut a, &held_b, (BOTH, DENY_NONE), b"w")?;
    let open = open.ok_or_else(|| format!("the OPEN of B's file answered {status}"))?;
    granted(lock_new(&mut a, &held_b, open, SPAN, b"l2"))?;
    Ok(())
}

// A sandbox forked from another carries its client name. While the record of
// that name waits for its own peer, another peer is told the name is in use;
// once grace is over the name is free.
#[test]
fn a_copied_name_waits_for_the_record_it_copies() -> Res<()> {
    let _turn = Turn::short_lease();
    let root = fresh_root("grant-copied", true)?;
    let server = Server::attesting(root.clone(), TWO_PEERS)?;
    let mut a = join(server.port(0)?, &root, b"name", None, false)?;
    hold(&mut a, b"held")?;
    drop(a);
    let server = server.restart()?;
    let port = server.port(0)?;
    let inuse = format!("status {}", rfc::CLID_INUSE);
    let copy = || join(port, &root, b"name", Some(OTHER), false);
    match copy() {
        Err(e) if e.contains(&inuse) => {}
        Err(e) => return fail(format!("another peer naming a pending record: {e}")),
        Ok(_) => return fail("another peer took a pending record's name"),
    }
    let end = Instant::now() + 6 * SHORT_LEASE;
    loop {
        match copy() {
            Ok(_) => return Ok(()),
            Err(e) if e.contains(&inuse) && Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(e) => return fail(format!("the name was never free: {e}")),
        }
    }
}
