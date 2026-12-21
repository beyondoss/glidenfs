//! Filehandles of objects the server no longer holds open (RFC 8881 §4.2.1,
//! persistent filehandles): a handle keeps naming its object after the
//! server dropped its descriptor, and names nothing once the object is gone.
use crate::{
    server::Server,
    util::{MODE, getattr, lookup_fh, mkdir, setattr},
    wire::{Client, Dec, Enc, How, Res, nfs},
};

const STALE: u32 = 70;
const CHANGE: u32 = 3;
/// More directories than any export keeps descriptors for (the resident
/// limit is at most 1,024), so the first ones have all been dropped.
const FLOOD: u32 = 1100;
const NAME: &[u8] = b"cold";

fn io<T>(done: std::io::Result<T>) -> Res<T> {
    done.map_err(|e| e.to_string())
}

fn flood(c: &mut Client) -> Res<()> {
    for i in 0..FLOOD {
        mkdir(c, format!("flood{i}").as_bytes())?;
    }
    Ok(())
}

/// PUTFH then GETATTR change on `fh`: the PUTFH status, and the change.
fn change_of(c: &mut Client, fh: &[u8]) -> Res<(u32, Option<u64>)> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH)
        .opaque(fh)
        .word(nfs::GETATTR)
        .word(2)
        .words(&[1 << CHANGE, 0]);
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    let put = d.op(nfs::PUTFH)?;
    if put != nfs::OK {
        return Ok((put, None));
    }
    d.ok(nfs::GETATTR)?;
    d.bitmap()?;
    Ok((put, Some(Dec(d.opaque(64)?).quad()?)))
}

fn remove(c: &mut Client, name: &[u8]) -> Res<u32> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH)
        .opaque(&c.dir)
        .word(nfs::REMOVE)
        .opaque(name);
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    d.op(nfs::REMOVE)
}

// RFC 8881 §4.2.1: a persistent filehandle names the object for as long as it
// exists, and §4.2.2/§15.1.2.7: once it does not, or the name now belongs to
// another object, the handle is NFS4ERR_STALE. A handle whose descriptor the
// server dropped under load still names a live object; one whose object was
// removed, or removed and replaced under the same name, is stale.
#[test]
fn h1_a_dropped_handle_names_its_object_until_it_is_removed_or_replaced() -> Res<()> {
    let server = Server::single("mkstate-cold-handles", false)?;
    let mut c = server.client(0, NAME)?;
    let kept = mkdir(&mut c, b"kept")?;
    let gone = mkdir(&mut c, b"gone")?;
    let swapped = mkdir(&mut c, b"swapped")?;
    flood(&mut c)?;
    let host = c.host_dir();
    io(std::fs::remove_dir(host.join("gone")))?;
    io(std::fs::remove_dir(host.join("swapped")))?;
    io(std::fs::create_dir(host.join("swapped")))?;
    assert_eq!(change_of(&mut c, &kept)?.0, nfs::OK, "a live object");
    assert_eq!(change_of(&mut c, &gone)?.0, STALE, "a removed object");
    assert_eq!(change_of(&mut c, &swapped)?.0, STALE, "a replaced object");
    server.stop()?;
    Ok(())
}

// RFC 8881 §5.8.1.4: the change attribute "MUST change when the object is
// modified" and is never lower than before: an object whose descriptor was
// dropped reports, cold, the change it had when it was last modified, and the
// same after the server reopens it.
#[test]
fn h2_a_dropped_objects_change_is_the_one_it_had() -> Res<()> {
    let server = Server::single("mkstate-cold-change", false)?;
    let mut c = server.client(0, NAME)?;
    let fh = mkdir(&mut c, b"changed")?;
    let before = change_of(&mut c, &fh)?.1;
    let mut mode = Enc::default();
    mode.word(0o700);
    assert_eq!(setattr(&mut c, &fh, &[MODE], &mode)?.0, nfs::OK);
    let after = change_of(&mut c, &fh)?.1;
    assert_ne!(before, after, "SETATTR changed the object");
    flood(&mut c)?;
    assert_eq!(change_of(&mut c, &fh)?.1, after, "cold");
    let again = lookup_fh(&mut c, b"changed")?;
    assert_eq!(change_of(&mut c, &again)?.1, after, "reopened");
    server.stop()?;
    Ok(())
}

// RFC 8881 §4.2.1: a handle names the object, not one of its names. A file with
// two names in a directory keeps its handle valid when the name it was first
// looked up by is removed, even after the server dropped its descriptor.
#[test]
fn h3_a_dropped_handle_survives_the_removal_of_the_name_it_was_found_by() -> Res<()> {
    let server = Server::single("mkstate-cold-names", false)?;
    let mut c = server.client(0, NAME)?;
    let host = c.host_dir();
    io(std::fs::write(host.join("first"), b""))?;
    io(std::fs::hard_link(host.join("first"), host.join("second")))?;
    let by_first = lookup_fh(&mut c, b"first")?;
    // An OPEN of the second name finds the object by it without a LOOKUP.
    let opened = c.open(1, 0, b"second-name", How::Existing(b"second"))?;
    assert_eq!(by_first, opened.fh, "one object, one handle");
    assert_eq!(c.close(&opened)?, nfs::OK);
    assert_eq!(remove(&mut c, b"first")?, nfs::OK);
    flood(&mut c)?;
    assert_eq!(change_of(&mut c, &by_first)?.0, nfs::OK);
    assert!(getattr(&mut c, &by_first, &[crate::util::NUMLINKS]).is_ok());
    server.stop()?;
    Ok(())
}
