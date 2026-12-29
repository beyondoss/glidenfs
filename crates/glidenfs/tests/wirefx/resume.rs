//! A planned restart keeps clients (design-restart.md): `STOPPED ... clean
//! TOKEN`, then `ADD ... resume=TOKEN`. To a client it is a lost session and no
//! more (RFC 8881 §2.10.13.1.3): its client ID, opens and locks are there, and
//! nobody waits for a grace period. Anything else about the saved state than
//! what the last stop wrote means the restart of §8.4.2.1.
use crate::{
    grace::{BOTH, DENY_NONE, lock_reclaim, reclaim, reclaim_complete},
    launched::{Folder, Launched},
    launcher::folders,
    ops::{Out, exec, granted, lock_new},
    rfc,
    server::Turn,
    wire::{Client, Conn, Dec, Enc, How, Res, StateId, fail, nfs},
};

const READ_LT: u32 = 1;
const WRITE_LT: u32 = 2;
const DENY_WRITE: u32 = 2;
const WRITE: u32 = 2;
const READ: u32 = 1;
const OPEN_CLAIM_FH: u32 = 4;
const STATE: &str = ".glidenfs-state";

/// The saved file holds no state: a start leaves only the mark that says so.
fn emptied(root: &std::path::Path) -> Res<bool> {
    let bytes = std::fs::read(root.join(STATE)).map_err(|e| e.to_string())?;
    Ok(bytes == b"GNFSNONE")
}
/// What a test does to the saved bytes.
type Change = fn(&mut Vec<u8>);

/// A client that holds a file no other may write, with a write lock in it.
pub(crate) struct Holder {
    pub(crate) client: Client,
    pub(crate) fh: Vec<u8>,
    pub(crate) open: StateId,
    pub(crate) lock: StateId,
}

impl Holder {
    pub(crate) fn new(folder: &Folder) -> Res<Self> {
        let mut client = folder.client(b"holder", false)?;
        let open = client.open(BOTH, DENY_WRITE, b"o", How::Create(b"held"))?;
        let span = (WRITE_LT, 0, 8);
        let lock = granted(lock_new(&mut client, &open.fh, open.id, span, b"l"))?;
        Ok(Self {
            client,
            fh: open.fh,
            open: open.id,
            lock,
        })
    }

    /// The status of a WRITE under `id`.
    pub(crate) fn write(&mut self, id: StateId) -> Res<u32> {
        let mut args = Enc::default();
        args.stateid(id).quad(0).word(0).opaque(b"held");
        Ok(exec(&mut self.client, &self.fh, nfs::WRITE, &args)?.0)
    }
}

/// OPEN of the file `fh` (CLAIM_FH, §18.16.1): the status and the stateid.
fn open_fh(client: &mut Client, fh: &[u8], access: u32) -> Res<(u32, Option<StateId>)> {
    let mut args = Enc::default();
    args.words(&[0, access, DENY_NONE])
        .quad(client.clientid)
        .opaque(b"c");
    args.words(&[0, OPEN_CLAIM_FH]);
    let (status, body) = exec(client, fh, nfs::OPEN, &args)?;
    let id = (status == nfs::OK)
        .then(|| Dec(&body).stateid())
        .transpose()?;
    Ok((status, id))
}

/// What another client gets for the holder's file: an open for writing, and a
/// read lock on the range the holder locks for writing.
fn contend(other: &mut Client, fh: &[u8]) -> Res<(u32, Out)> {
    let (denied, _) = open_fh(other, fh, WRITE)?;
    let (_, read) = open_fh(other, fh, READ)?;
    let read = read.ok_or("the file does not open for reading")?;
    let lock = lock_new(other, fh, read, (READ_LT, 0, 8), b"m")?;
    Ok((denied, lock))
}

/// What a client does after a server restart that kept it (RFC 8881
/// §2.10.13.1.3): a new connection, BADSESSION for the old session, then
/// CREATE_SESSION on the client ID it has.
pub(crate) fn rejoin(client: &mut Client, folder: &Folder) -> Res<()> {
    client.conns = vec![Conn::open_at(folder.port)?];
    let gone = client.call(0, (1, 0, 0, false), &Enc::default(), 0)?;
    if gone.sequence != nfs::BADSESSION {
        return fail(format!("the old session answered {}", gone.sequence));
    }
    client.new_session()
}

fn served(name: &str) -> Res<(Folder, Launched)> {
    let folder = folders(name, 1)?.pop().ok_or("no folder")?;
    let server = Launched::start(&[&folder])?;
    server.ready(&[&folder])?;
    Ok((folder, server))
}

fn status_of_a_new_open(client: &mut Client, name: &[u8]) -> Res<u32> {
    let opened = client.try_open(BOTH, DENY_NONE, b"n", How::Create(name))?;
    Ok(opened.err().unwrap_or(nfs::OK))
}

// RFC 8881 §2.10.13.1.3 and §8.4.2: what a client holds lasts as long as the
// server's knowledge of it. A resumed server has it: the old client ID takes a
// new session, the old stateids do I/O, the deny mode and the lock still keep
// others out, and a new OPEN waits for no grace period. The server itself is
// replaced in between, as an update does. The saved file is gone once read.
#[test]
fn a_resumed_export_keeps_clients_opens_and_locks() -> Res<()> {
    let _turn = Turn::real_lease();
    let (a, mut server) = served("resume-kept")?;
    let mut holder = Holder::new(&a)?;
    let mut other = a.client(b"other", false)?;
    for round in 0..3 {
        assert_eq!(server.stop(&a)?, "clean", "round {round}");
        assert!(a.root.join(STATE).exists(), "round {round}: nothing saved");
        let resume = server.resume()?;
        server.terminate()?;
        assert!(server.exit()?.success());
        server = Launched::start(&[])?;
        server.serve(&a, &resume)?;
        assert!(emptied(&a.root)?, "round {round}: still there");
        rejoin(&mut holder.client, &a)?;
        rejoin(&mut other, &a)?;
        assert_eq!(holder.write(holder.lock)?, nfs::OK, "round {round}");
        assert_eq!(holder.write(holder.open)?, nfs::OK, "round {round}");
        let (denied, lock) = contend(&mut other, &holder.fh)?;
        assert_eq!(denied, rfc::SHARE_DENIED, "round {round}");
        assert_eq!(lock, Out::Denied { lo: 0, len: 8 }, "round {round}");
        let name = format!("new-{round}");
        assert_eq!(status_of_a_new_open(&mut other, name.as_bytes())?, nfs::OK);
    }
    Ok(())
}

// RFC 8881 §8.4.2.1: a server that does not have the state begins a grace
// period and the client ID is stale. So does a start with no token, one with
// an earlier stop's token, and one after another instance served in between.
#[test]
fn only_the_last_stops_token_resumes() -> Res<()> {
    let _turn = Turn::real_lease();
    let (a, mut server) = served("resume-stale")?;
    let mut holder = Holder::new(&a)?;
    assert_eq!(server.stop(&a)?, "clean");
    let first = server.resume()?;
    for (case, words) in [("no token", ""), ("an earlier token", first.as_str())] {
        server.serve(&a, words)?;
        assert!(emptied(&a.root)?, "{case}: still there");
        let stale = rejoin(&mut holder.client, &a);
        assert!(stale.is_err(), "{case}: resumed");
        let mut other = a.client(case.as_bytes(), false)?;
        let refused = status_of_a_new_open(&mut other, b"after")?;
        assert_eq!(refused, rfc::GRACE, "{case}");
        assert_eq!(server.stop(&a)?, "clean", "{case}");
    }
    Ok(())
}

// The token is the hash of what was written: a file changed since, however
// little, is not the state the stop saved, and nothing of it is loaded.
#[test]
fn a_saved_state_that_was_changed_is_not_loaded() -> Res<()> {
    let _turn = Turn::real_lease();
    let changes: [(&str, Change); 3] = [
        ("cut", |bytes| bytes.truncate(bytes.len() / 2)),
        ("flipped", |bytes| {
            bytes.iter_mut().rev().take(1).for_each(|b| *b ^= 1)
        }),
        ("empty", Vec::clear),
    ];
    for (case, change) in changes {
        let (a, mut server) = served(&format!("resume-{case}"))?;
        let mut holder = Holder::new(&a)?;
        assert_eq!(server.stop(&a)?, "clean", "{case}");
        let resume = server.resume()?;
        let file = a.root.join(STATE);
        let mut bytes = std::fs::read(&file).map_err(|e| e.to_string())?;
        change(&mut bytes);
        std::fs::write(&file, bytes).map_err(|e| e.to_string())?;
        server.serve(&a, &resume)?;
        assert!(emptied(&a.root)?, "{case}: still there");
        assert!(rejoin(&mut holder.client, &a).is_err(), "{case}: resumed");
        let mut other = a.client(b"other", false)?;
        let refused = status_of_a_new_open(&mut other, b"after")?;
        assert_eq!(refused, rfc::GRACE, "{case}");
    }
    Ok(())
}

// §8.5: a file removed while open is gone for everyone, and the stop knows
// it. Its open is revoked and its client told, the rest is kept, and nobody
// waits.
#[test]
fn a_file_removed_while_open_is_revoked_and_nobody_waits() -> Res<()> {
    let _turn = Turn::real_lease();
    let (a, mut server) = served("resume-gone")?;
    let mut holder = Holder::new(&a)?;
    let kept = holder
        .client
        .open(BOTH, DENY_NONE, b"k", How::Create(b"kept"))?;
    std::fs::remove_file(holder.client.host_dir().join("held")).map_err(|e| e.to_string())?;
    assert_eq!(server.stop(&a)?, "clean");
    let resume = server.resume()?;
    server.serve(&a, &resume)?;
    rejoin(&mut holder.client, &a)?;
    let mut args = Enc::default();
    args.stateid(kept.id).quad(0).word(0).opaque(b"kept");
    let (status, _) = exec(&mut holder.client, &kept.fh, nfs::WRITE, &args)?;
    assert_eq!(status, nfs::OK, "the file that is there");
    let gone = holder.write(holder.open)?;
    assert_ne!(gone, nfs::OK, "a file that is not there");
    let mut other = a.client(b"other", false)?;
    assert_eq!(status_of_a_new_open(&mut other, b"after")?, nfs::OK);
    Ok(())
}

// §8.4.2.1: a file the state says is there and that cannot be opened again,
// for whatever reason, may still be there. Nothing is resumed: the server has
// a grace period, in which the lock is nobody else's and its holder reclaims
// it. ext4 answers ESTALE (116) for a file it could not read, so that says no
// more than EIO (5).
#[test]
fn an_open_that_cannot_be_made_again_leaves_its_lock_to_be_reclaimed() -> Res<()> {
    let _turn = Turn::real_lease();
    for errno in ["116", "5"] {
        let (a, mut server) = served(&format!("resume-unreadable-{errno}"))?;
        let holder = Holder::new(&a)?;
        assert_eq!(server.stop(&a)?, "clean", "errno {errno}");
        let resume = server.resume()?;
        server.terminate()?;
        assert!(server.exit()?.success());
        let fault = format!("resume-open=errno:{errno}");
        let env = [("GLIDENFS_FAULT", fault.as_str())];
        server = Launched::with_env(&["--recovery"], &[], &env)?;
        server.serve(&a, &resume)?;
        let mut rival = a.client(b"rival", false)?;
        let refused = open_fh(&mut rival, &holder.fh, WRITE)?.0;
        assert_eq!(refused, rfc::GRACE, "errno {errno}");
        let mut back = a.client(b"holder", true)?;
        let (status, open) = reclaim(&mut back, &holder.fh, (BOTH, DENY_WRITE), b"o")?;
        let open = open.ok_or_else(|| format!("errno {errno}: reclaim answered {status}"))?;
        granted(lock_reclaim(
            &mut back,
            &holder.fh,
            open,
            (WRITE_LT, 0, 8),
            b"l",
        ))?;
        assert_eq!(reclaim_complete(&mut back)?, nfs::OK);
        let (denied, lock) = contend(&mut rival, &holder.fh)?;
        assert_eq!(denied, rfc::SHARE_DENIED, "errno {errno}");
        assert_eq!(lock, Out::Denied { lo: 0, len: 8 }, "errno {errno}");
    }
    Ok(())
}
