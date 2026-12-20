//! Syscall fault-injection tests for rows NA-03 and NR-15 of
//! `verify/audit/namespace.md`. A named point in `durable/fault.rs` fails the
//! syscall site under test; each expectation comes from the RFC 8881 text
//! quoted at the test, never from what the code returns.
#![allow(clippy::indexing_slicing, reason = "test tables on small known sizes")]
use super::durable::fault;
use super::namespace_gaps::{fixture, getattr_one, handle, name, op, readdir};
use super::*;
use crate::status::{ACCESS, BAD_XDR, DELAY, INVAL, IO, SERVERFAULT, STALE};

const OP_SAVEFH: u32 = 32;
const OP_LINK: u32 = 11;
const OP_REMOVE: u32 = 28;
const OP_RENAME: u32 = 29;
/// fattr4 ids that need the file system statistics (RFC 8881 §5.8.2).
const STATFS_ATTRS: [u32; 6] = [21, 22, 23, 42, 43, 44];
/// The status of a failed syscall, the errno EIO (RFC 8881 §15.1.1.4).
const ERRNO_IO: &str = "errno:5";
/// RFC 8881 §5.8.1.12: fattr4_rdattr_error is attribute 11.
const RDATTR_ERROR: u32 = 1 << 11;
const ATTR_TYPE: u32 = 1 << 1;
/// RFC 8881 §15.2, the READDIR row: the statuses a READDIR may return.
const READDIR_LISTED: [Status; 6] = [ACCESS, BAD_XDR, DELAY, INVAL, IO, SERVERFAULT];
/// RFC 8881 §15.2, the GETATTR row, the subset a failed syscall can map to.
const GETATTR_LISTED: [Status; 6] = [ACCESS, DELAY, INVAL, IO, SERVERFAULT, STALE];

// RFC 8881 §5.8 (GETATTR): "The server MUST return an error if it supports an
// attribute on the target but cannot obtain its value. In that case, no
// attribute values will be returned." Every attribute that needs the file
// system statistics fails the whole GETATTR when the statistics cannot be read,
// with a status from the GETATTR list of §15.2, and works again afterwards.
#[test]
fn a_statistics_attribute_that_cannot_be_read_fails_the_getattr() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    for attr in STATFS_ATTRS {
        ops.set(Handle::Real(volume.root.clone()));
        {
            let _armed = fault::arm(&format!("statvfs={ERRNO_IO}"))?;
            let err = getattr_one(&mut ops, attr).err();
            assert!(
                err.as_ref().is_some_and(|e| GETATTR_LISTED.contains(e)),
                "attribute {attr}: {err:?}"
            );
        }
        let (bits, data) = getattr_one(&mut ops, attr)?;
        assert_eq!((bits, data.len()), (vec![attr], 8), "attribute {attr}");
    }
    Ok(())
}

pub(super) fn saved_in_root(ops: &mut Files<'_>, volume: &Volume, object: &[u8]) -> Result<()> {
    ops.set(handle(volume, object)?);
    op(ops, OP_SAVEFH, &[])?;
    ops.set(Handle::Real(volume.root.clone()));
    Ok(())
}

/// Fixture self-test, not a row: each post-effect point fires at its call
/// site, so the red tests of NC-40 observe the injected failure and nothing
/// else. The request fails with the injected errno and, as the fixture
/// documents, the change it followed has already happened.
#[test]
fn each_post_effect_point_fires_at_its_call_site() -> Result<()> {
    let (t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    {
        let _armed = fault::arm(&format!("linked={ERRNO_IO}"))?;
        saved_in_root(&mut ops, &volume, b"f")?;
        assert_eq!(op(&mut ops, OP_LINK, &name(b"g")?).err(), Some(IO));
    }
    assert!(t.0.join("g").exists(), "the link had taken effect");
    {
        let _armed = fault::arm(&format!("renamed={ERRNO_IO}"))?;
        ops.set(Handle::Real(volume.root.clone()));
        op(&mut ops, OP_SAVEFH, &[])?;
        let mut a = Output::default();
        a.opaque(b"g")?;
        a.opaque(b"h")?;
        assert_eq!(op(&mut ops, OP_RENAME, &a.0).err(), Some(IO));
    }
    assert!(t.0.join("h").exists() && !t.0.join("g").exists());
    {
        let _armed = fault::arm(&format!("unlinked={ERRNO_IO}"))?;
        ops.set(Handle::Real(volume.root.clone()));
        assert_eq!(op(&mut ops, OP_REMOVE, &name(b"h")?).err(), Some(IO));
    }
    assert!(!t.0.join("h").exists());
    Ok(())
}

// RFC 8881 §18.23.3: "In some cases, the server may encounter an error while
// obtaining the attributes for a directory entry. ... If the client does not
// request the attribute [rdattr_error], the server has no choice but to return
// failure for the entire READDIR operation." The failure is a status of the
// READDIR list of §15.2, which has neither NFS4ERR_NOENT nor NFS4ERR_XDEV. With
// rdattr_error requested the READDIR succeeds. READDIR changes nothing.
#[test]
fn an_unreadable_entry_fails_the_whole_readdir_with_a_listed_status() -> Result<()> {
    let plan = ERRNO_IO;
    {
        let (t, volume) = fixture()?;
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Real(volume.root.clone()));
        let before = readdir(&mut ops, &[ATTR_TYPE])?;
        {
            let _armed = fault::arm(&format!("readdir-entry={plan}"))?;
            let err = readdir(&mut ops, &[ATTR_TYPE]).err();
            assert!(
                err.as_ref().is_some_and(|e| READDIR_LISTED.contains(e)),
                "{plan} without rdattr_error: {err:?}"
            );
            readdir(&mut ops, &[RDATTR_ERROR | ATTR_TYPE])?;
        }
        assert_eq!(readdir(&mut ops, &[ATTR_TYPE])?, before, "{plan}");
        assert!(t.0.join("f").exists() && t.0.join("d").exists(), "{plan}");
    }
    Ok(())
}
