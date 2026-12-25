//! A clean stop saves a client; the `ADD` that resumes it names who may be a
//! client now (RFC 8881 §8.4.3). A principal left off that grant is not
//! resumed and keeps no record. Run under `verify/kerberos.sh`; alice is this
//! process, bob a child with his own credential cache.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![cfg(feature = "krb5i")]

mod support;

use std::{
    io::{Error, Read, Result, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};
use support::{BOTH, Controlled, PRINCIPAL, Signed, eventually, free_port, fresh_root, serial};

const EXCHANGE_ID: u32 = 42;
const CREATE_SESSION: u32 = 43;
const SEQUENCE: u32 = 53;
const RECLAIM_COMPLETE: u32 = 58;
const PUTROOTFH: u32 = 24;
const LOOKUP: u32 = 15;
const OPEN: u32 = 18;
const CLID_INUSE: u32 = 10017;
/// The client name bob takes and alice later asks for.
const NAME: &[u8] = b"bobs";

/// A counted byte string as XDR words.
fn packed(bytes: &[u8]) -> Result<Vec<u32>> {
    let mut words = vec![u32::try_from(bytes.len()).map_err(Error::other)?];
    words.extend(bytes.chunks(4).map(|chunk| {
        let mut word = [0; 4];
        word.iter_mut()
            .zip(chunk)
            .for_each(|(to, &from)| *to = from);
        u32::from_be_bytes(word)
    }));
    Ok(words)
}

/// EXCHANGE_ID of [`NAME`]: the COMPOUND status and the result words.
fn exchange(client: &mut Signed, seq: u32, verifier: u32) -> Result<(u32, Vec<u32>)> {
    let mut args = vec![EXCHANGE_ID, 0, verifier];
    args.extend(packed(NAME)?);
    args.extend([0, 0, 0]);
    client.compound_ops(seq, 1, &args)
}

/// Bob becomes a client with a session and an open file.
#[test]
fn child_holds_a_file() -> Result<()> {
    let Ok(port) = std::env::var("GLIDENFS_CHILD_PORT") else {
        return Ok(()); // run alone, nothing to do: the parent test starts this one
    };
    let mut bob = eventually(port.parse().map_err(Error::other)?, Duration::from_secs(10))?;
    let (status, results) = exchange(&mut bob, 3, 1)?;
    let [_, _, _, high, low, sequence, ..] = results[..] else {
        return Err(Error::other(format!("EXCHANGE_ID {status}")));
    };
    let channel = [0, 65_536, 65_536, 4096, 16, 1, 0];
    let mut args = vec![CREATE_SESSION, high, low, sequence, 0];
    args.extend(channel);
    args.extend(channel);
    args.extend([0x4000_0000, 1, 0]);
    let (status, results) = bob.compound_ops(4, 1, &args)?;
    let [_, _, _, a, b, c, d, ..] = results[..] else {
        return Err(Error::other(format!("CREATE_SESSION {status}")));
    };
    let complete = [SEQUENCE, a, b, c, d, 1, 0, 0, 0, RECLAIM_COMPLETE, 0];
    assert_eq!(bob.compound_ops(5, 2, &complete)?.0, 0, "RECLAIM_COMPLETE");
    let mut open = vec![SEQUENCE, a, b, c, d, 2, 0, 0, 0, PUTROOTFH, LOOKUP];
    open.extend(packed(b"v000")?);
    open.extend([OPEN, 0, 3, 0, high, low]);
    open.extend(packed(b"o")?);
    // OPEN4_CREATE, UNCHECKED4 with no attributes, CLAIM_NULL.
    open.extend([1, 0, 0, 0, 0]);
    open.extend(packed(b"f")?);
    assert_eq!(bob.compound_ops(6, 4, &open)?.0, 0, "OPEN");
    println!("RESULT held");
    Ok(())
}

fn bob_holds_a_file(port: u16) -> Result<()> {
    let ccache =
        std::env::var("GLIDENFS_BOB_CCACHE").map_err(|e| Error::other(format!("bob: {e}")))?;
    let out = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "child_holds_a_file", "--nocapture"])
        .env("KRB5CCNAME", ccache)
        .env("GLIDENFS_CHILD_PORT", port.to_string())
        .output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    if out.status.success() && text.contains("RESULT held") {
        Ok(())
    } else {
        Err(Error::other(format!("bob: {text}")))
    }
}

/// An empty export root with the key and epoch a new volume starts from.
fn recovery_root(name: &str) -> Result<PathBuf> {
    let root = fresh_root(name)?;
    let mut key = [0_u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut key)?;
    for (file, contents) in [
        (".glidenfs-key", &key[..]),
        (".glidenfs-epoch", b"GNFSNEW1"),
    ] {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(file))?
            .write_all(contents)?;
    }
    Ok(root)
}

/// The next line that is neither `BUSY` nor `IDLE`.
fn line(server: &mut Controlled) -> Result<String> {
    loop {
        let line = server.line()?;
        if !(line.starts_with("BUSY ") || line.starts_with("IDLE ")) {
            return Ok(line);
        }
    }
}

fn add(server: &mut Controlled, port: u16, root: &Path, rest: &str) -> Result<()> {
    let root = root.display();
    server.send_line(&format!("ADD 127.0.0.1 {port} {root} {rest} direct"))?;
    assert_eq!(line(server)?, format!("READY 127.0.0.1 {port}"));
    Ok(())
}

/// Bob holds a file, the export is stopped and added again under `grant` with
/// what the stop saved, and alice asks for bob's client name: the status.
fn alice_asks_for_bobs_name(label: &str, grant: &str) -> Result<u32> {
    let port = free_port()?;
    let root = recovery_root(label)?;
    let mut server = Controlled::launcher()?;
    add(&mut server, port, &root, BOTH)?;
    bob_holds_a_file(port)?;
    server.send_line(&format!("STOP 127.0.0.1 {port}"))?;
    let stopped = line(&mut server)?;
    let clean = format!("STOPPED 127.0.0.1 {port} clean ");
    let token = stopped
        .strip_prefix(&clean)
        .ok_or_else(|| Error::other(format!("the stop said {stopped:?}")))?;
    add(&mut server, port, &root, &format!("{grant} resume={token}"))?;
    let mut alice = eventually(port, Duration::from_secs(10))?;
    Ok(exchange(&mut alice, 3, 2)?.0)
}

// While bob is still admitted his client is there and its name is taken. Once
// he is off the grant neither the saved session nor a record holds the name.
#[test]
fn a_removed_principal_is_not_resumed() -> Result<()> {
    let _turn = serial();
    let kept = alice_asks_for_bobs_name("krb5-grant-kept", BOTH)?;
    assert_eq!(kept, CLID_INUSE, "bob was not there to be taken from");
    let removed = alice_asks_for_bobs_name("krb5-grant-removed", PRINCIPAL)?;
    assert_eq!(removed, 0, "bob outlived the grant that removed him");
    Ok(())
}
