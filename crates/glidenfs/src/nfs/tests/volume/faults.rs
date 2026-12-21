//! Syscall faults through COMPOUND: rows NA-03 and NR-15 of
//! `verify/audit/namespace.md`. A named point in `volume/durable/fault.rs`
//! fails the syscall site under test for this thread; each expectation comes
//! from the RFC 8881 text quoted at the test.
use super::namespace::typed_tree;
use super::*;
use crate::status::{ACCESS, BAD_XDR, DELAY, INVAL, IO, SERVERFAULT, STALE};
use crate::volume::arm_fault;

const OP_READDIR: u32 = 26;
const ERRNO_NOENT: &str = "errno:2";
const ERRNO_XDEV: &str = "errno:18";
/// The status of a failed syscall, the errno EIO (RFC 8881 §15.1.1.4).
const ERRNO_IO: &str = "errno:5";
/// fattr4 ids that need the file system statistics (RFC 8881 §5.8.2).
const STATFS_ATTRS: [u32; 6] = [21, 22, 23, 42, 43, 44];
/// RFC 8881 §5.8.1.12: fattr4_rdattr_error is attribute 11.
const RDATTR_ERROR: u32 = 1 << 11;
const ATTR_TYPE: u32 = 1 << 1;
/// Largest READDIR reply the channel grants.
const READDIR_BYTES: u32 = 1 << 16;
/// RFC 8881 §15.2, the READDIR row: the statuses a READDIR may return.
const READDIR_LISTED: [Status; 6] = [ACCESS, BAD_XDR, DELAY, INVAL, IO, SERVERFAULT];
/// RFC 8881 §15.2, the GETATTR row, the subset a failed syscall can map to.
const GETATTR_LISTED: [Status; 6] = [ACCESS, DELAY, INVAL, IO, SERVERFAULT, STALE];

/// GETATTR of the one attribute `id` (ids below 64).
fn getattr_one(id: u32) -> Output {
    let (low, high) = if id < 32 {
        (1 << id, 0)
    } else {
        (0, 1 << (id - 32))
    };
    let mut a = Output::default();
    a.words(&[OP_GETATTR, 2, low, high]);
    a
}

/// READDIR from cookie 0 requesting the attributes `bits` (one bitmap word).
fn readdir_bits(bits: u32) -> Output {
    let mut a = Output::default();
    a.word(OP_READDIR);
    a.quad(0);
    a.quad(0);
    a.words(&[READDIR_BYTES, READDIR_BYTES, 1, bits]);
    a
}

// RFC 8881 §5.8 (GETATTR): "The server MUST return an error if it supports an
// attribute on the target but cannot obtain its value. In that case, no
// attribute values will be returned." Every attribute that needs the file
// system statistics fails the whole GETATTR when the statistics cannot be read,
// with a status from the GETATTR list of §15.2, and works again afterwards.
#[test]
fn nf_a_statistics_attribute_that_cannot_be_read_fails_the_getattr() -> Result<()> {
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    for attr in STATFS_ATTRS {
        {
            let _armed = arm_fault(&format!("statvfs={ERRNO_IO}"))?;
            let got = f.at(&mut p, Place::Root, &getattr_one(attr))?;
            assert!(
                GETATTR_LISTED.contains(&Status(got.status)),
                "attribute {attr}: {}",
                got.status
            );
            assert!(got.body.is_empty(), "attribute {attr}: values returned");
        }
        let got = f.at(&mut p, Place::Root, &getattr_one(attr))?;
        assert_eq!(got.status, 0, "attribute {attr} after the fault");
        let mut x = Input(&got.body);
        let words = x.word()?;
        for _ in 0..words {
            x.word()?;
        }
        assert_eq!(x.opaque(usize::MAX)?.len(), 8, "attribute {attr}");
    }
    Ok(())
}

// RFC 8881 §18.23.3: "In some cases, the server may encounter an error while
// obtaining the attributes for a directory entry. ... If the client does not
// request the attribute [rdattr_error], the server has no choice but to return
// failure for the entire READDIR operation." The failure is a status of the
// READDIR list of §15.2, which has neither NFS4ERR_NOENT nor NFS4ERR_XDEV. With
// rdattr_error requested the READDIR succeeds. READDIR changes nothing.
// An entry that vanished (ENOENT) is a removal that raced the listing; the
// reply is then the directory without it (§18.23.3: "a list of directory
// entries"), so READDIR succeeds with or without rdattr_error and the entry is
// not in the reply.
#[test]
fn nf_an_unreadable_entry_fails_the_whole_readdir_with_a_listed_status() -> Result<()> {
    for (plan, vanished) in [(ERRNO_IO, false), (ERRNO_NOENT, true), (ERRNO_XDEV, false)] {
        let f = Fixture::new()?;
        typed_tree(&f)?;
        let mut p = f.caller_sized(true, 8192, READDIR_BYTES)?;
        let before = f.at(&mut p, Place::Root, &readdir_bits(ATTR_TYPE))?;
        assert_eq!(before.status, 0, "control READDIR");
        {
            let _armed = arm_fault(&format!("readdir-entry={plan}"))?;
            let plain = f.at(&mut p, Place::Root, &readdir_bits(ATTR_TYPE))?;
            if vanished {
                // The cookie verifier, no entry (a zero word), then eof TRUE.
                let mut empty = before.body.get(..8).ok_or(BAD_XDR)?.to_vec();
                empty.extend([0, 0, 0, 0, 0, 0, 0, 1]);
                assert_eq!(plain.status, 0, "{plan}");
                assert_eq!(plain.body, empty, "{plan}");
            } else {
                assert!(
                    READDIR_LISTED.contains(&Status(plain.status)),
                    "{plan} without rdattr_error: {}",
                    plain.status
                );
            }
            let asked = f.at(&mut p, Place::Root, &readdir_bits(RDATTR_ERROR | ATTR_TYPE))?;
            assert_eq!(asked.status, 0, "{plan} with rdattr_error");
        }
        let after = f.at(&mut p, Place::Root, &readdir_bits(ATTR_TYPE))?;
        assert_eq!(after.body, before.body, "{plan}");
        assert!(
            f.root.join("f").exists() && f.root.join("d").exists(),
            "{plan}"
        );
    }
    Ok(())
}
