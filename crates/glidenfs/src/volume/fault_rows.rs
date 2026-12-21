//! Syscall fault-injection tests for rows NA-03, NC-40 and NR-15 of
//! `verify/audit/namespace.md`. A named point in `durable/fault.rs` fails the
//! syscall site under test; each expectation comes from the RFC 8881 text
//! quoted at the test, never from what the code returns.
#![allow(clippy::indexing_slicing, reason = "test tables on small known sizes")]
use super::durable::fault;
use super::namespace_gaps::{fixture, handle, name, op};
use super::*;

fn name_arg(n: &str) -> Result<Vec<u8>> {
    name(n.as_bytes())
}

fn exists(t: &Path, n: &str) -> bool {
    t.join(n).symlink_metadata().is_ok()
}

const OP_SAVEFH: u32 = 32;
const OP_LINK: u32 = 11;
const OP_REMOVE: u32 = 28;
const OP_RENAME: u32 = 29;
const OP_LOOKUP: u32 = 15;

pub(super) fn saved_in_root(ops: &mut Files<'_>, volume: &Volume, object: &[u8]) -> Result<()> {
    ops.set(handle(volume, object)?);
    op(ops, OP_SAVEFH, &[])?;
    ops.set(Handle::Real(volume.root.clone()));
    Ok(())
}

/// One operation under a fault that lands right after its change took effect.
struct Case {
    plan: &'static str,
    run: fn(&Volume, &mut Files<'_>) -> Result<Vec<u8>>,
    /// Whether the change is visible on the backing file system.
    performed: fn(&Path) -> bool,
    /// The names the change touched, for the LOOKUPs after the fault.
    names: [&'static str; 2],
}

const POST_EFFECT: [(&str, Case); 3] = [
    (
        "RENAME",
        Case {
            plan: "renamed=errno:5",
            run: |volume, ops| {
                ops.set(Handle::Real(volume.root.clone()));
                op(ops, OP_SAVEFH, &[])?;
                let mut a = Output::default();
                a.opaque(b"f")?;
                a.opaque(b"moved")?;
                op(ops, OP_RENAME, &a.0)
            },
            performed: |t| exists(t, "moved") && !exists(t, "f"),
            names: ["f", "moved"],
        },
    ),
    (
        "LINK",
        Case {
            plan: "linked=errno:5",
            run: |volume, ops| {
                saved_in_root(ops, volume, b"f")?;
                op(ops, OP_LINK, &name(b"g")?)
            },
            performed: |t| exists(t, "g"),
            names: ["f", "g"],
        },
    ),
    (
        "REMOVE",
        Case {
            plan: "unlinked=errno:5",
            run: |volume, ops| {
                ops.set(Handle::Real(volume.root.clone()));
                op(ops, OP_REMOVE, &name(b"f")?)
            },
            performed: |t| !exists(t, "f"),
            names: ["f", "f"],
        },
    ),
];

// RFC 8881 §18.26.3: "The operation is required to be atomic to the client."
// An error reply for a RENAME after which the entry has moved, or a success
// reply for one that moved nothing, is not atomic. The same reading applies to
// LINK (§18.9.3) and REMOVE (§18.25.3): the reply a client acts on and caches
// (§2.10.6.1) must say whether the change happened. The RFC names no sentence
// for these two beyond that reading, recorded here. The fault lands where the
// catalog of handles is updated, after the syscall (NC-40); the directory
// fsync after it is a durability barrier and is not under test. Control:
// unarmed, the same request succeeds and the change is visible, so a failure
// below comes from the injected point and nothing else.
#[test]
fn a_change_that_took_effect_is_reported_as_done() -> Result<()> {
    for (operation, case) in POST_EFFECT {
        let (t, volume) = fixture()?;
        (case.run)(&volume, &mut volume.compound(ClientId(1)))?;
        assert!((case.performed)(&t.0), "control run of {operation}");
        let (t, volume) = fixture()?;
        let object = volume.open_child(&volume.root, b"f")?.id.clone();
        assert!(lock(&volume.handles)?.catalog.knows(&object));
        let replied = {
            let _armed = fault::arm(case.plan)?;
            (case.run)(&volume, &mut volume.compound(ClientId(1)))
        };
        let performed = (case.performed)(&t.0);
        assert!(
            performed && replied.is_ok(),
            "{operation} replied {:?} with the change {}",
            replied.as_ref().err(),
            if performed { "made" } else { "not made" }
        );
        // Fail loud and cleaned up: the failure was counted, the catalog
        // dropped what it could no longer vouch for, and a LOOKUP of every
        // name the change touched answers what the disk holds.
        assert_eq!(
            volume
                .catalog_repairs
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert!(
            !lock(&volume.handles)?.catalog.knows(&object),
            "{operation}"
        );
        let mut ops = volume.compound(ClientId(1));
        for name in case.names {
            ops.set(Handle::Real(volume.root.clone()));
            let found = op(&mut ops, OP_LOOKUP, &name_arg(name)?);
            assert_eq!(
                found.is_ok(),
                exists(&t.0, name),
                "{operation}: LOOKUP {name}"
            );
        }
        let known = lock(&volume.handles)?.catalog.knows(&object);
        assert_eq!(
            known,
            exists(&t.0, case.names[1]),
            "{operation}: catalog after LOOKUP"
        );
    }
    Ok(())
}
