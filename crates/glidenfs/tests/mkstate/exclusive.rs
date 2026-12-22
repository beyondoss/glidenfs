//! OPEN with EXCLUSIVE4_1 (RFC 8881 §18.16.3): the verifier lives with the file.
use crate::{
    util::{CHANGE, MODE, getattr},
    wire::{Client, Dec, Enc, Res, nfs},
};

const EXIST: u32 = 17;

/// OPEN of `name` in the client's directory, `EXCLUSIVE4_1` with `verifier`,
/// size 0 and mode `mode`: the status and, on success, the file handle.
fn open_exclusive(
    c: &mut Client,
    name: &[u8],
    verifier: [u8; 8],
    mode: u32,
    owner: &[u8],
) -> Res<(u32, Vec<u8>)> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH).opaque(&c.dir);
    ops.words(&[nfs::OPEN, 0, 3, 0])
        .quad(c.clientid)
        .opaque(owner);
    ops.words(&[1, 3]).fixed(&verifier);
    ops.words(&[2, 0x10, 2, 12, 0, 0, mode]); // size 0 and the mode
    ops.word(0).opaque(name).word(nfs::GETFH);
    let done = c.run(&ops, 3)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    let status = d.op(nfs::OPEN)?;
    if status != nfs::OK {
        return Ok((status, Vec::new()));
    }
    d.stateid()?;
    d.take(20)?;
    d.word()?;
    d.bitmap()?;
    d.word()?;
    d.ok(nfs::GETFH)?;
    Ok((status, d.opaque(128)?.to_vec()))
}

// RFC 8881 §18.16.3: "If the object does not exist, the server creates the
// object and stores the verifier with the object. If the object does exist and
// the stored verifier matches the client provided verifier, the server uses
// the existing object as the newly created object. If the stored verifier does
// not match, then an error of NFS4ERR_EXIST is returned." EXCLUSIVE4_1
// "attributes may be provided", so the first create applies the mode. The retry
// changes nothing, size 0 included, so the change attribute holds (§5.8.1.4).
#[test]
fn x1_an_exclusive_create_is_idempotent_for_its_verifier_only() -> Res<()> {
    let mut c = Client::new(2)?;
    let (status, first) = open_exclusive(&mut c, b"x", *b"verifier", 0o640, b"o1")?;
    assert_eq!(status, nfs::OK, "the create");
    let made = getattr(&mut c, &first, &[CHANGE, MODE])?;
    assert_eq!(made.mode, Some(0o640));
    let (status, again) = open_exclusive(&mut c, b"x", *b"verifier", 0o640, b"o2")?;
    assert_eq!(status, nfs::OK, "the retry with the same verifier");
    assert_eq!(again, first, "the retry opens the same file");
    let kept = getattr(&mut c, &first, &[CHANGE])?;
    assert_eq!(kept.change, made.change, "the retry changed the file");
    let (status, _) = open_exclusive(&mut c, b"x", *b"another!", 0o640, b"o3")?;
    assert_eq!(status, EXIST, "a different verifier");
    Ok(())
}
