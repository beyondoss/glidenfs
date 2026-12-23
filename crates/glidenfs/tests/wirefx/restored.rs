//! A volume started again from an older copy of itself (a restored snapshot,
//! a lost machine). The copy takes the epoch counter back with it, so nothing
//! a client compares across instances may come from the volume's content
//! alone. The copy is made as a block snapshot restores it: the same files,
//! older bytes.

use crate::{
    grace::{A, BOTH, DENY_NONE, reclaim},
    ops::exec,
    rfc,
    server::{Server, Turn},
    wire::{Client, Dec, Enc, How, Res, StateId, nfs},
};
use std::path::{Path, PathBuf};

const UNSTABLE: u32 = 0;
/// The all-zero stateid (RFC 8881 §8.2.3): I/O under no OPEN, so no client
/// state and no grace period follows from it.
pub(crate) const ANONYMOUS: StateId = StateId {
    seq: 0,
    other: [0; 12],
};

/// The server's own files and the one data file, as they are now.
struct Copy(Vec<(PathBuf, Option<Vec<u8>>)>);

impl Copy {
    fn take(root: &Path) -> Res<Self> {
        [".glidenfs-epoch", ".glidenfs-clients", "v000/f"]
            .map(|name| {
                let path = root.join(name);
                match std::fs::read(&path) {
                    Ok(bytes) => Ok((path, Some(bytes))),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((path, None)),
                    Err(e) => Err(e.to_string()),
                }
            })
            .into_iter()
            .collect::<Res<_>>()
            .map(Self)
    }

    /// Write the old bytes back into the same files.
    fn restore(&self) -> Res<()> {
        for (path, bytes) in &self.0 {
            match bytes {
                Some(bytes) => std::fs::write(path, bytes),
                None => match std::fs::remove_file(path) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    other => other,
                },
            }
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

/// A server that ran once over a volume holding `v000/f`, stopped, and the
/// copy taken then.
fn copied(name: &str) -> Res<(Vec<PathBuf>, Copy)> {
    let root = crate::server::fresh_root(name, true)?;
    std::fs::write(root.join("v000/f"), b"old bytes").map_err(|e| e.to_string())?;
    let roots = Server::start(std::slice::from_ref(&root), true)?.stop()?;
    Ok((roots, Copy::take(&root)?))
}

fn handle_of_f(c: &mut Client) -> Res<Vec<u8>> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTROOTFH)
        .word(nfs::LOOKUP)
        .opaque(b"v000")
        .word(nfs::LOOKUP)
        .opaque(b"f")
        .word(nfs::GETFH);
    let done = c.run(&ops, 4)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTROOTFH)?;
    d.ok(nfs::LOOKUP)?;
    d.ok(nfs::LOOKUP)?;
    d.ok(nfs::GETFH)?;
    Ok(d.opaque(128)?.to_vec())
}

/// An UNSTABLE4 WRITE at offset 0: the reply's write verifier.
pub(crate) fn write_unstable(c: &mut Client, fh: &[u8], data: &[u8]) -> Res<[u8; 8]> {
    let mut args = Enc::default();
    args.stateid(ANONYMOUS).quad(0).word(UNSTABLE).opaque(data);
    let (status, body) = exec(c, fh, nfs::WRITE, &args)?;
    assert_eq!(status, nfs::OK, "WRITE");
    let mut d = Dec(&body);
    d.word()?; // count
    d.word()?; // committed
    d.fixed::<8>()
}

pub(crate) fn commit(c: &mut Client, fh: &[u8]) -> Res<[u8; 8]> {
    let mut args = Enc::default();
    args.quad(0).word(0);
    let (status, body) = exec(c, fh, nfs::COMMIT, &args)?;
    assert_eq!(status, nfs::OK, "COMMIT");
    Dec(&body).fixed::<8>()
}

/// The change attribute (RFC 8881 §5.8.1.4, attribute 3).
fn change(c: &mut Client, fh: &[u8]) -> Res<u64> {
    let mut args = Enc::default();
    args.bitmap(&[1 << 3]);
    let (status, body) = exec(c, fh, nfs::GETATTR, &args)?;
    assert_eq!(status, nfs::OK, "GETATTR");
    let mut d = Dec(&body);
    d.bitmap()?;
    d.word()?; // attribute bytes
    d.quad()
}

// RFC 8881 §18.32.3: "The only guarantees made by the server are that it will
// not destroy any data without changing the value of writeverf", and §18.3.3:
// "The server must vary the value of the write verifier at each server event
// or instantiation that may lead to a loss of uncommitted data." A restart
// from an older copy loses the data, so COMMIT answers another verifier and
// the client sends its WRITE again.
#[test]
fn a_restart_from_an_older_copy_has_a_new_write_verifier() -> Res<()> {
    let _turn = Turn::real_lease();
    let (roots, copy) = copied("wirefx-restored-verifier")?;
    let server = Server::start(&roots, true)?;
    let mut c = server.client(0, b"restored")?;
    let fh = handle_of_f(&mut c)?;
    let written = write_unstable(&mut c, &fh, b"unsaved!!")?;
    drop(c);
    drop(server);
    copy.restore()?;
    let server = Server::start(&roots, true)?;
    let mut c = server.client(0, b"restored")?;
    assert_ne!(
        commit(&mut c, &fh)?,
        written,
        "the client would keep the unsaved write as saved"
    );
    Ok(())
}

// RFC 8881 §5.8.1.4: change is "A value created by the server that the client
// can use to determine if file data, directory contents, or attributes of the
// object have been modified." The file the lost instance wrote and the file
// the restored one wrote differ, so their values must, or the client keeps its
// cache of the first.
#[test]
fn a_restart_from_an_older_copy_does_not_repeat_a_change_value() -> Res<()> {
    let _turn = Turn::real_lease();
    let (roots, copy) = copied("wirefx-restored-change")?;
    let mut seen = Vec::new();
    for data in [b"lost data", b"new  data"] {
        let server = Server::start(&roots, true)?;
        let mut c = server.client(0, b"restored")?;
        let fh = handle_of_f(&mut c)?;
        let untouched = change(&mut c, &fh)?;
        write_unstable(&mut c, &fh, data)?;
        seen.push((untouched, change(&mut c, &fh)?));
        drop(c);
        drop(server);
        copy.restore()?;
    }
    assert_ne!(seen[0].0, seen[1].0, "the untouched file");
    assert_ne!(seen[0].1, seen[1].1, "the written file");
    Ok(())
}

// RFC 8881 §8.4.3: a server must not let a client reclaim state it may no
// longer hold. The client records in an older copy may name a client that has
// since lost its state, and the server cannot tell. The launcher removes the
// record file after restoring (design-launcher-contract.md): then nothing is
// reclaimed and the client learns it lost its state (NFS4ERR_NO_GRACE).
#[test]
fn after_a_restore_without_client_records_nothing_is_reclaimed() -> Res<()> {
    let _turn = Turn::real_lease();
    let server = Server::single("wirefx-restored-records", true)?;
    let mut a = server.known(A)?;
    let fh = a.open(BOTH, DENY_NONE, b"o", How::Create(b"f"))?.fh;
    drop(a);
    let roots = server.stop()?;
    let records = roots[0].join(".glidenfs-clients");
    assert!(records.exists(), "the copy holds no record to resurrect");
    std::fs::remove_file(records).map_err(|e| e.to_string())?;
    let server = Server::start(&roots, true)?;
    let mut a = server.returning(A)?;
    assert_eq!(
        reclaim(&mut a, &fh, (BOTH, DENY_NONE), b"o")?.0,
        rfc::NO_GRACE
    );
    Ok(())
}
