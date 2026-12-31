//! The in-sandbox client's NFSv4.1 against the real server binary (design
//! section 13 and task-nfsc 3): every operation, lost replies, and a server
//! killed and restarted under opens and locks.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![cfg(feature = "fixture")]

#[path = "../wirefx/port.rs"]
mod port;
mod records;
mod rig;
mod server;

use glidenfs_client::nfs::{Access, Error, How, LockOwner, Range, SetAttr, Special};
use glidenfs_wire::{
    attr::FileType,
    status::{EXIST, FBIG, NOENT},
    xdr::Status,
};
use rig::{Ask, FILE_LIMIT, Server, client, me, relay, settled, volume};
use std::{
    error::Error as Failure,
    path::PathBuf,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

type Outcome = Result<(), Box<dyn Failure>>;

fn pattern(length: usize, seed: u8) -> Vec<u8> {
    (0..length)
        .map(|i| (i % 251).to_le_bytes()[0] ^ seed)
        .collect()
}

/// Whether the server answered `error` with `status`.
fn refused(error: &Option<Error>, status: Status) -> bool {
    matches!(error, Some(Error::Status { status: said, .. }) if *said == status)
}

const FIRST_BYTES: Range = Range {
    lo: 0,
    hi: 99,
    write: true,
};

#[test]
fn every_operation_answers_as_the_server_says() -> Outcome {
    let server = Server::new("ops")?;
    let (one, two) = (
        client(server.address(), "one")?,
        client(server.address(), "two")?,
    );
    let me = me();
    let root = volume(&one)?;
    let folder = one
        .ask()
        .make(&me, &root, b"d", Special::Directory, 0o755)?;
    let (open, file) =
        one.ask()
            .open(&me, &folder.handle, b"f", Access::Both, How::Create(0o640))?;
    assert_eq!(file.attr.mode, 0o640);
    let again = one.ask().open(
        &me,
        &folder.handle,
        b"f",
        Access::Both,
        How::Exclusive(0o600, [1; 8]),
    );
    assert!(refused(&again.err(), EXIST));

    one.write(open, 0, b"")?;
    // Several transfers' worth, over several slots.
    let data = pattern(5 * (1 << 20) + 17, 3);
    one.write(open, 0, &data)?;
    let mut back = vec![0; data.len() + 100];
    let mut got = 0;
    // In pieces; then from the middle.
    while got < back.len() {
        let end = (got + 70_000).min(back.len());
        let into = back.get_mut(got..end).unwrap_or_default();
        let n = one.read(open, got as u64, into)?;
        if n == 0 {
            break;
        }
        got += n;
    }
    let differs = data.iter().zip(&back).position(|(a, b)| a != b);
    assert_eq!((got, differs), (data.len(), None), "sequential read");
    let mut middle = [0; 9];
    assert_eq!(one.read(open, 1 << 20, &mut middle)?, 9);
    assert_eq!(data.get(1 << 20..(1 << 20) + 9), Some(&middle[..]));

    let shorter = SetAttr {
        size: Some(10),
        mode: Some(0o600),
        ..SetAttr::default()
    };
    let attr = one.ask().setattr(&me, &file.handle, Some(open), &shorter)?;
    assert_eq!(
        (attr.size, attr.mode, attr.kind),
        (10, 0o600, FileType::Regular)
    );
    assert_eq!(two.getattr(&me, &file.handle)?, attr);

    one.ask().lock(open, LockOwner(7), FIRST_BYTES)?;
    let (other, _) = two.ask().open_handle(&me, &file.handle, Access::Both)?;
    assert!(two.test_lock(other, LockOwner(9), FIRST_BYTES)?.is_some());
    assert!(matches!(
        two.ask().lock(other, LockOwner(9), FIRST_BYTES),
        Err(Error::Status { .. })
    ));
    one.ask().unlock(
        open,
        LockOwner(7),
        Range {
            hi: 49,
            ..FIRST_BYTES
        },
    )?;
    two.ask().lock(
        other,
        LockOwner(9),
        Range {
            hi: 49,
            ..FIRST_BYTES
        },
    )?;
    assert!(
        two.test_lock(other, LockOwner(9), FIRST_BYTES)?.is_some(),
        "the rest is held"
    );
    two.ask().close(other)?;

    one.ask().rename(&me, &folder.handle, b"f", &root, b"g")?;
    one.ask().link(&me, &file.handle, &folder.handle, b"h")?;
    one.ask()
        .make(&me, &folder.handle, b"s", Special::Symlink(b"../g"), 0o777)?;
    one.ask()
        .make(&me, &folder.handle, b"p", Special::Fifo, 0o600)?;
    let link = one.lookup(&me, &folder.handle, b"s")?;
    assert_eq!(one.readlink(&me, &link.handle)?, b"../g");
    let listing = two.readdir(&me, &folder.handle, 0, [0; 8])?;
    let mut names: Vec<_> = listing.entries.iter().map(|e| e.name.clone()).collect();
    names.sort();
    assert_eq!(
        (names, listing.end),
        (vec![b"h".to_vec(), b"p".to_vec(), b"s".to_vec()], true)
    );
    for name in [&b"h"[..], b"p", b"s"] {
        one.ask().remove(&me, &folder.handle, name)?;
    }
    one.ask().remove(&me, &root, b"d")?;
    assert!(refused(&one.lookup(&me, &root, b"d").err(), NOENT));
    one.ask().close(open)?;
    one.renew()?;
    Ok(())
}

// The server takes the start of a write and refuses the rest, as on a full
// disk. Told of the refusal alone, a program would send the stored bytes
// again, and at the end of a file they would be there twice.
#[test]
fn a_write_refused_partway_counts_what_was_stored() -> Outcome {
    let server = Server::file_limited("limited")?;
    let one = client(server.address(), "one")?;
    let me = me();
    let root = volume(&one)?;
    let (open, file) = one
        .ask()
        .open(&me, &root, b"f", Access::Both, How::Create(0o600))?;
    const ROOM: usize = 5_000;
    let before = pattern(usize::try_from(FILE_LIMIT)? - ROOM, 1);
    let data = pattern(3 * ROOM, 2);
    let (fits, over) = data.split_at(ROOM);
    let expected: Vec<u8> = [&before[..], fits].concat();
    let holds = || -> Outcome {
        let mut back = vec![0; expected.len() + 1];
        let mut got = 0;
        while let n @ 1.. = one.read(open, got as u64, back.get_mut(got..).unwrap_or_default())? {
            got += n;
        }
        assert!(back.get(..got) == Some(&expected[..]), "{got} bytes held");
        Ok(())
    };
    assert_eq!(one.write(open, 0, &before)?, before.len());

    assert_eq!(one.append(open, &data)?, ROOM);
    assert!(refused(&one.append(open, over).err(), FBIG));
    holds()?;

    let shorter = SetAttr {
        size: Some(before.len() as u64),
        ..SetAttr::default()
    };
    one.ask().setattr(&me, &file.handle, Some(open), &shorter)?;
    assert_eq!(one.write(open, before.len() as u64, &data)?, ROOM);
    holds()?;
    one.ask().close(open)?;
    Ok(())
}

// A loss of the owner's log takes the opens made before it: calls through
// them fail. They are still closed, locks and all: one that stayed would keep
// the log from ever being set aside.
#[test]
fn an_open_a_loss_took_is_still_closed() -> Outcome {
    let server = Server::new("lost-close")?;
    let (one, two) = (
        client(server.address(), "one")?,
        client(server.address(), "two")?,
    );
    let losses = Arc::new(AtomicU64::new(0));
    one.follow_losses(Arc::clone(&losses));
    let me = me();
    let root = volume(&one)?;
    let (open, file) = one
        .ask()
        .open(&me, &root, b"f", Access::Both, How::Create(0o600))?;
    one.ask().lock(open, LockOwner(7), FIRST_BYTES)?;

    losses.store(1, Ordering::Release);
    assert!(one.lost(open) && one.any_lost());
    one.ask().close(open)?;
    assert!(!one.any_lost(), "the record of the open is kept");

    // The server let its lock go.
    let (other, _) = two.ask().open_handle(&me, &file.handle, Access::Both)?;
    two.ask().lock(other, LockOwner(9), FIRST_BYTES)?;
    two.ask().close(other)?;
    Ok(())
}

// RFC 8881 §2.10.6: a retry of the same slot and sequence is answered from
// the reply cache, so a request whose reply was lost runs once. Run a second
// time, each of these would answer EXIST or NOENT.
#[test]
fn a_lost_reply_does_not_run_a_request_twice() -> Outcome {
    let server = Server::new("cut")?;
    let (address, faults) = relay(server.address())?;
    let one = client(address, "cut")?;
    let me = me();
    let root = volume(&one)?;
    let lose = || faults.drop_replies.store(1, Ordering::SeqCst);
    lose();
    let folder = one
        .ask()
        .make(&me, &root, b"d", Special::Directory, 0o755)?
        .handle;
    lose();
    let (open, file) = one.ask().open(
        &me,
        &folder,
        b"f",
        Access::Both,
        How::Exclusive(0o600, [2; 8]),
    )?;
    lose();
    one.ask().lock(open, LockOwner(1), FIRST_BYTES)?;
    lose();
    one.write(open, 0, b"once")?;
    lose();
    one.ask().link(&me, &file.handle, &folder, b"l")?;
    lose();
    one.ask().rename(&me, &folder, b"l", &folder, b"m")?;
    lose();
    one.ask().remove(&me, &folder, b"m")?;
    lose();
    one.ask().close(open)?;
    assert_eq!(one.counts.connection_errors.load(Ordering::Relaxed), 8);
    // Every connection at once.
    faults.cut();
    assert_eq!(one.getattr(&me, &file.handle)?.size, 4);
    Ok(())
}

#[test]
fn calls_keep_their_connections() -> Outcome {
    let server = Server::new("conns")?;
    let (address, faults) = relay(server.address())?;
    let one = client(address, "conns")?;
    let me = me();
    let root = volume(&one)?;
    for _ in 0..50 {
        one.getattr(&me, &root)?;
    }
    // EXCHANGE_ID, CREATE_SESSION and every slot's calls on the one.
    assert_eq!(faults.accepted.load(Ordering::SeqCst), 1);
    Ok(())
}

/// Linux's own client on the same export, unmounted when dropped.
struct Mounted(PathBuf);

impl Mounted {
    fn new(port: u16) -> Result<Self, Box<dyn Failure>> {
        let at = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("mnt-{port}"));
        std::fs::create_dir_all(&at)?;
        // No attribute or name cache: each look asks the server.
        let options = format!("vers=4.1,proto=tcp,sec=sys,port={port},noac,lookupcache=none");
        run(Command::new("mount")
            .args(["-t", "nfs4", "-o", &options, "127.0.0.1:/v000"])
            .arg(&at))?;
        Ok(Self(at))
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = run(Command::new("umount").arg("-l").arg(&self.0));
    }
}

fn run(command: &mut Command) -> Outcome {
    let status = command.status()?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| format!("{command:?}: {status}").into())
}

#[test]
#[ignore = "mounts with Linux's client: needs root and mount.nfs4"]
fn two_of_our_clients_and_linuxs_share_files() -> Outcome {
    let server = Server::new("shared")?;
    let port = server.address().port();
    let linux = Mounted::new(port)?;
    let (one, two) = (
        client(server.address(), "first")?,
        client(server.address(), "second")?,
    );
    let me = me();
    let root = volume(&one)?;
    let (open, file) = one
        .ask()
        .open(&me, &root, b"f", Access::Both, How::Create(0o644))?;
    one.write(open, 0, b"from ours")?;
    let path = linux.0.join("f");
    assert_eq!(std::fs::read(&path)?, b"from ours");

    // Linux's flock is a whole-file byte-range lock on NFSv4.
    let flock = || {
        run(Command::new("flock")
            .args(["-n", "-x"])
            .arg(&path)
            .arg("true"))
    };
    one.ask().lock(open, LockOwner(1), FIRST_BYTES)?;
    assert!(flock().is_err(), "Linux takes a lock ours holds");
    one.ask().unlock(open, LockOwner(1), FIRST_BYTES)?;
    flock()?;

    std::fs::write(&path, b"from Linux")?;
    let (other, _) = two.ask().open_handle(&me, &file.handle, Access::Read)?;
    let mut back = [0; 32];
    let n = two.read(other, 0, &mut back)?;
    assert_eq!(back.get(..n), Some(&b"from Linux"[..]));

    two.ask().rename(&me, &root, b"f", &root, b"g")?;
    assert!(!path.exists());
    assert_eq!(std::fs::read(linux.0.join("g"))?, b"from Linux");
    std::fs::remove_file(linux.0.join("g"))?;
    assert!(refused(&one.lookup(&me, &root, b"g").err(), NOENT));
    two.ask().close(other)?;
    one.ask().close(open)?;
    Ok(())
}

// RFC 8881 §8.4.2: after a restart a client reclaims its opens and locks in
// the grace period, and nobody else takes them.
#[test]
fn a_killed_server_gets_the_opens_and_locks_back() -> Outcome {
    let mut server = Server::new("restart")?;
    let (address, faults) = relay(server.address())?;
    let (one, two) = (
        client(address, "holder")?,
        client(server.address(), "other")?,
    );
    let me = me();
    let root = volume(&one)?;
    let (open, file) = one
        .ask()
        .open(&me, &root, b"f", Access::Both, How::Create(0o600))?;
    one.write(open, 0, b"before")?;
    one.ask().lock(open, LockOwner(1), FIRST_BYTES)?;
    let (other, _) = two.ask().open_handle(&me, &file.handle, Access::Both)?;

    server.kill()?;
    server.restart()?;

    settled(|| one.write(open, 6, b" and after"))?;
    settled(|| two.getattr(&me, &file.handle))?;
    // Refused for grace until both have reclaimed, then for the lock.
    assert!(settled(|| two.test_lock(other, LockOwner(2), FIRST_BYTES))?.is_some());
    let mut back = [0; 16];
    assert_eq!(settled(|| one.read(open, 0, &mut back))?, 16);
    assert_eq!(&back, b"before and after");
    assert_eq!(one.counts.recoveries.load(Ordering::Relaxed), 1);
    assert_eq!(one.counts.lost.load(Ordering::Relaxed), 0);

    // A request that may have run on the server that died is not repeated:
    // the caller is told the outcome is unknown.
    faults.drop_replies.store(1, Ordering::SeqCst);
    let asking = std::thread::scope(|scope| -> Result<_, Box<dyn Failure>> {
        faults.down.store(true, Ordering::SeqCst);
        let asking = scope.spawn(|| {
            one.ask()
                .make(&me, &root, b"maybe", Special::Directory, 0o755)
        });
        std::thread::sleep(std::time::Duration::from_secs(1));
        server.kill()?;
        server.restart()?;
        faults.down.store(false, Ordering::SeqCst);
        Ok(asking.join().map_err(|_| "the call panicked")?)
    })?;
    assert!(matches!(asking, Err(Error::Indeterminate)), "{asking:?}");
    settled(|| one.lookup(&me, &root, b"f"))?;
    let mut ending = one.ask();
    settled(|| ending.unlock(open, LockOwner(1), FIRST_BYTES))?;
    let mut closing = one.ask();
    settled(|| closing.close(open))?;
    let mut last = two.ask();
    settled(|| last.close(other))?;
    Ok(())
}
