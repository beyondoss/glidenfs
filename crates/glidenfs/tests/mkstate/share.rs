//! Share reservations against I/O with the anonymous stateid (RFC 8881 §9.1.2).
use crate::wire::{Client, Dec, Enc, How, Res, StateId, nfs};

const LOCKED: u32 = 10012;

/// READ of `count` bytes at 0 with the anonymous stateid: status, then data.
fn anonymous_read(c: &mut Client, fh: &[u8], count: u32) -> Res<(u32, Vec<u8>)> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH)
        .opaque(fh)
        .word(nfs::READ)
        .stateid(StateId {
            seq: 0,
            other: [0; 12],
        })
        .quad(0)
        .word(count);
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    let status = d.op(nfs::READ)?;
    if status != nfs::OK {
        return Ok((status, Vec::new()));
    }
    d.boolean()?;
    Ok((status, d.opaque(1 << 20)?.to_vec()))
}

// RFC 8881 §9.1.2: "Regardless of whether a stateid for anonymous state or a
// stateid returned by the server is used, if there is a conflicting share
// reservation ... the server MUST refuse to service the READ or WRITE
// operation", and "when the OPEN denies READ or WRITE operations, that denial
// results in such operations being rejected with error NFS4ERR_LOCKED". An
// OPEN that denies only WRITE does not refuse a READ, and neither does one
// that denies nothing.
#[test]
fn s1_an_open_that_denies_read_refuses_an_anonymous_read() -> Res<()> {
    let mut a = Client::new(2)?;
    let mut b = Client::new(2)?;
    let writer = a.open(2, 0, b"w", How::Create(b"f"))?;
    let fh = writer.fh.clone();
    // No deny: another client's anonymous READ is served (and empty file: no data).
    assert_eq!(anonymous_read(&mut b, &fh, 10)?, (nfs::OK, Vec::new()));
    a.close(&writer)?;
    let deny_write = a.open(1, 2, b"dw", How::Existing(b"f"))?;
    assert_eq!(anonymous_read(&mut b, &fh, 10)?.0, nfs::OK, "DENY_WRITE");
    a.close(&deny_write)?;
    let deny_read = a.open(2, 1, b"dr", How::Existing(b"f"))?;
    assert_eq!(anonymous_read(&mut b, &fh, 10)?.0, LOCKED, "DENY_READ");
    a.close(&deny_read)?;
    assert_eq!(anonymous_read(&mut b, &fh, 10)?.0, nfs::OK, "after CLOSE");
    Ok(())
}
