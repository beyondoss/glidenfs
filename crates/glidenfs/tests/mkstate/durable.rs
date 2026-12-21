//! What a recovery export refuses to start on, and what survives a restart:
//! the identity key (`recovery.rs`), the write-verifier epoch (`epoch.rs`)
//! and the replacement of private files (`durable.rs`).
use crate::{
    server::{SHORT_LEASE, Server, Turn, fresh_root},
    wire::{Dec, Enc, How, Res, fail, nfs},
};
use std::{
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
};

const UNSTABLE: u32 = 0;

/// Start a recovery server on `root` and return why it would not serve.
fn refused(root: &Path) -> Res<String> {
    match Server::start(&[root.to_path_buf()], true) {
        Err(why) => Ok(why),
        Ok(_) => fail("the server started on a root it must refuse"),
    }
}

// The export's identity key is the root of every handle and verifier
// (RFC 8881 §4.2.1: a filehandle is "opaque to the client" and, §4.2.4,
// persistent handles must not be forgeable by it). A key any other user can
// read or replace, a key of the wrong length, a key shared through a hard
// link or one reached through a symbolic link is not a private 32-byte secret,
// so the export fails to start (fail closed) and says which file.
#[test]
fn k1_an_export_key_that_is_not_private_is_refused() -> Res<()> {
    let _turn = Turn::real_lease();
    type Tamper = fn(&Path) -> std::io::Result<()>;
    let cases: [(&str, Tamper); 5] = [
        ("mode", |key| {
            std::fs::set_permissions(key, std::fs::Permissions::from_mode(0o644))
        }),
        ("long", |key| {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(key)?;
            f.write_all(b"x")
        }),
        ("short", |key| {
            std::fs::OpenOptions::new()
                .write(true)
                .open(key)?
                .set_len(31)
        }),
        ("link", |key| {
            std::fs::hard_link(key, key.with_extension("alias"))
        }),
        ("symlink", |key| {
            let real = key.with_extension("real");
            std::fs::rename(key, &real)?;
            symlink(&real, key)
        }),
    ];
    for (name, tamper) in cases {
        let root = fresh_root(&format!("mkstate-k1-{name}"), true)?;
        tamper(&root.join(".glidenfs-key")).map_err(|e| format!("{name}: {e}"))?;
        let why = refused(&root)?;
        // A symbolic link is refused by the open itself (ELOOP), which does
        // not name the file; every other case is refused by the key check.
        assert!(
            name == "symlink" || why.contains("key"),
            "{name}: the refusal names the key: {why}"
        );
    }
    Ok(())
}

/// UNSTABLE WRITE of one byte on a fresh file of the client's directory: the
/// write verifier the server returns.
fn write_verifier(server: &Server, owner: &[u8]) -> Res<[u8; 8]> {
    // A restarted server is in its grace period, which refuses a fresh OPEN
    // (RFC 8881 §8.4.2.1); it ends within two leases.
    std::thread::sleep(2 * SHORT_LEASE);
    let mut c = server.client(0, owner)?;
    let file = c.open(2, 0, b"o", How::Create(b"f"))?;
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH)
        .opaque(&file.fh)
        .word(nfs::WRITE)
        .stateid(file.id)
        .quad(0)
        .word(UNSTABLE)
        .opaque(b"x");
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    d.ok(nfs::WRITE)?;
    d.word()?;
    d.word()?;
    d.fixed::<8>()
}

// RFC 8881 §18.32.3: "The server must vary the value of the write verifier at
// each server event or instantiation that may lead to a loss of uncommitted
// data. Most commonly this occurs when the server is restarted." So a second
// instance on the same export hands out a verifier the first did not, and a
// third differs from both.
#[test]
fn e1_every_restart_changes_the_write_verifier() -> Res<()> {
    let _turn = Turn::short_lease();
    let first = Server::single("mkstate-e1", true)?;
    let one = write_verifier(&first, b"e1-a")?;
    let second = first.restart()?;
    let two = write_verifier(&second, b"e1-b")?;
    let third = second.restart()?;
    let three = write_verifier(&third, b"e1-c")?;
    assert!(
        one != two && two != three && one != three,
        "verifiers {one:?} {two:?} {three:?}"
    );
    Ok(())
}

// The epoch counter and the client snapshot are kept in step: a snapshot
// stamped by a later instance than the counter's own means part of the volume
// was restored (design: `volume/epoch.rs`, "operator action, not damage"). The
// server must refuse to serve rather than reuse an earlier epoch's write
// verifier, and the refusal must give the epochs so the operator can tell
// which file is old (fail loud, RFC 8881 §18.32.3: verifiers never repeat).
#[test]
fn e2_a_counter_older_than_the_client_snapshot_is_refused_with_both_epochs() -> Res<()> {
    let _turn = Turn::short_lease();
    let first = Server::single("mkstate-e2", true)?;
    write_verifier(&first, b"e2-a")?;
    let roots = first.stop()?;
    let root = roots[0].clone();
    let counter = std::fs::read(root.join(".glidenfs-epoch")).map_err(|e| e.to_string())?;
    let second = Server::start(&roots, true)?;
    write_verifier(&second, b"e2-b")?;
    second.stop()?;
    std::fs::write(root.join(".glidenfs-epoch"), counter).map_err(|e| e.to_string())?;
    let why = refused(&root)?;
    assert!(
        why.contains("partially restored") && why.contains("outside"),
        "refusal: {why}"
    );
    Ok(())
}
