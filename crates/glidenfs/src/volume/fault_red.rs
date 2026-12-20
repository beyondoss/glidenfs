//! RED tests found with the syscall fault points (NC-40, NR-15) of
//! `verify/audit/namespace.md`. A named point in `durable/fault.rs` fails the
//! syscall site under test; each expectation comes from the RFC 8881 text
//! quoted at the test, never from what the code returns.
#![allow(clippy::indexing_slicing, reason = "test tables on small known sizes")]
use super::durable::fault;
use super::fault_rows::saved_in_root;
use super::namespace_gaps::{fixture, name, op, readdir};
use super::*;
use crate::status::{ACCESS, BAD_XDR, DELAY, INVAL, IO, SERVERFAULT};

const OP_SAVEFH: u32 = 32;
const OP_LINK: u32 = 11;
const OP_REMOVE: u32 = 28;
const OP_RENAME: u32 = 29;
/// The status of a failed syscall, the errno EIO (RFC 8881 §15.1.1.4).
const ERRNO_IO: &str = "errno:5";
const ERRNO_NOENT: &str = "errno:2";
const ERRNO_XDEV: &str = "errno:18";
/// RFC 8881 §5.8.1.12: fattr4_rdattr_error is attribute 11.
const RDATTR_ERROR: u32 = 1 << 11;
const ATTR_TYPE: u32 = 1 << 1;
/// RFC 8881 §15.2, the READDIR row: the statuses a READDIR may return.
const READDIR_LISTED: [Status; 6] = [ACCESS, BAD_XDR, DELAY, INVAL, IO, SERVERFAULT];

fn exists(t: &Path, n: &str) -> bool {
    t.join(n).symlink_metadata().is_ok()
}

/// The outcome of one operation under a fault that lands right after the
/// change took effect: whether the client saw success, and whether the change
/// is visible on the backing file system.
struct Outcome {
    replied: Result<Vec<u8>>,
    performed: bool,
}

impl Outcome {
    fn consistent(&self) -> bool {
        self.replied.is_ok() == self.performed
    }
}

// RFC 8881 §18.26.3: "The operation is required to be atomic to the client."
// An error reply for a RENAME after which the entry has moved, or a success
// reply for one that moved nothing, is not atomic. The same reading applies to
// LINK (§18.9.3) and REMOVE (§18.25.3): the reply a client acts on and caches
// (§2.10.6.1) must say whether the change happened. The RFC names no
// sentence for these two beyond that reading, recorded here.
fn after_the_change(
    plan: &str,
    run: impl Fn(&Volume, &mut Files<'_>) -> Result<Vec<u8>>,
    performed: impl Fn(&Path) -> bool,
) -> Result<Outcome> {
    // Control: unarmed, the same request succeeds and the change is visible,
    // so a failure below comes from the injected point and nothing else.
    let (t, volume) = fixture()?;
    run(&volume, &mut volume.compound(ClientId(1)))?;
    assert!(performed(&t.0), "control run for {plan}");
    let (t, volume) = fixture()?;
    let replied = {
        let _armed = fault::arm(plan);
        run(&volume, &mut volume.compound(ClientId(1)))
    };
    Ok(Outcome {
        replied,
        performed: performed(&t.0),
    })
}

#[test]
fn a_rename_that_took_effect_is_reported_as_done() -> Result<()> {
    let outcome = after_the_change(
        &format!("renamed={ERRNO_IO}"),
        |volume, ops| {
            ops.set(Handle::Real(volume.root.clone()));
            op(ops, OP_SAVEFH, &[])?;
            let mut a = Output::default();
            a.opaque(b"f")?;
            a.opaque(b"moved")?;
            op(ops, OP_RENAME, &a.0)
        },
        |t| exists(t, "moved") && !exists(t, "f"),
    )?;
    assert!(
        outcome.consistent(),
        "RENAME replied {:?} with the entry {}",
        outcome.replied.as_ref().err(),
        if outcome.performed {
            "moved"
        } else {
            "in place"
        }
    );
    Ok(())
}

#[test]
fn a_link_that_took_effect_is_reported_as_done() -> Result<()> {
    let outcome = after_the_change(
        &format!("linked={ERRNO_IO}"),
        |volume, ops| {
            saved_in_root(ops, volume, b"f")?;
            op(ops, OP_LINK, &name(b"g")?)
        },
        |t| exists(t, "g"),
    )?;
    assert!(
        outcome.consistent(),
        "LINK replied {:?} with the new name {}",
        outcome.replied.as_ref().err(),
        if outcome.performed {
            "present"
        } else {
            "absent"
        }
    );
    Ok(())
}

#[test]
fn a_remove_that_took_effect_is_reported_as_done() -> Result<()> {
    let outcome = after_the_change(
        &format!("unlinked={ERRNO_IO}"),
        |volume, ops| {
            ops.set(Handle::Real(volume.root.clone()));
            op(ops, OP_REMOVE, &name(b"f")?)
        },
        |t| !exists(t, "f"),
    )?;
    assert!(
        outcome.consistent(),
        "REMOVE replied {:?} with the entry {}",
        outcome.replied.as_ref().err(),
        if outcome.performed { "gone" } else { "present" }
    );
    Ok(())
}

// RFC 8881 §18.23.3: "In some cases, the server may encounter an error while
// obtaining the attributes for a directory entry. ... If the client does not
// request the attribute [rdattr_error], the server has no choice but to return
// failure for the entire READDIR operation." The failure is a status of the
// READDIR list of §15.2, which has neither NFS4ERR_NOENT nor NFS4ERR_XDEV. With
// rdattr_error requested the READDIR succeeds. READDIR changes nothing.
#[test]
fn an_entry_that_vanished_or_crossed_a_mount_fails_readdir_with_a_listed_status() -> Result<()> {
    for plan in [ERRNO_NOENT, ERRNO_XDEV] {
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
        assert!(exists(&t.0, "f") && exists(&t.0, "d"), "{plan}");
    }
    Ok(())
}
