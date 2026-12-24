//! Persistent-mode tests for rows NF-11 and NA-14b of
//! `verify/audit/namespace.md`, on the loop-mounted ext4 fixture of
//! `volume/ext4.rs`. Every expectation comes from the RFC 8881 text quoted at
//! the test, never from what the code returns.
use super::ext4::Ext4;
use super::namespace_gaps::{create_dir, getattr_one, name, op};
use super::*;
use crate::{ids::ClientId, volume::tests::Served};

const OP_LOOKUP: u32 = 15;
/// fattr4 id of `change` (RFC 8881 §5.8.1.4).
const ATTR_CHANGE: u32 = 3;
/// Mutations of one directory, each a new state of it.
const MUTATIONS: usize = 5;

/// CREATE leaves the new directory as the current filehandle; make one in the root.
fn mkdir(volume: &Served, ops: &mut Files<'_>, name: &str) -> Result<()> {
    ops.set(Handle::Real(volume.root_id()));
    create_dir(ops, name.as_bytes(), &[], &[])?;
    Ok(())
}

fn at(volume: &Served, ops: &mut Files<'_>, path: &[&[u8]]) -> Result<()> {
    ops.set(Handle::Real(volume.root_id()));
    for part in path {
        op(ops, OP_LOOKUP, &name(part)?)?;
    }
    Ok(())
}

/// The change attribute of the child directory `d` of the root, read through
/// a compound of its own so that no handle of `d` outlives the call.
fn change_of_d(volume: &Served) -> Result<u64> {
    let mut ops = volume.compound(ClientId(1));
    at(volume, &mut ops, &[b"d"])?;
    Ok(Input(&getattr_one(&mut ops, ATTR_CHANGE)?.1).quad()?)
}

/// Make one entry in `d`, a new state of `d`.
fn mutate_d(volume: &Served) -> Result<()> {
    let mut ops = volume.compound(ClientId(1));
    at(volume, &mut ops, &[b"d"])?;
    let entry = format!("e{}", random::<4>()?.map(|b| format!("{b:02x}")).concat());
    create_dir(&mut ops, entry.as_bytes(), &[], &[])?;
    Ok(())
}

// NA-14b, eviction half. RFC 8881 §5.8.1.4 (the change attribute is a value the client uses to
// determine if the directory contents were modified) and §10.2 (it "is
// guaranteed to change for each update to the file"): two different
// states of one directory must never report the same change value, whether or
// not the server dropped its handle for the directory in between. Mutate `d`,
// push it out of the handle table, mutate it again within the same ext4
// timestamp tick, and compare every state's value.  This half passed before the epoch scheme:
// it fails if an evicted object reseeds instead of resuming.
// Kept: the handle table's capacity (`handles.limit`) and `pinned` are
// internal; no COMPOUND can force an eviction of one directory and observe it.
// The restart half of NA-14b is `nfs/tests/volume/persist.rs`.
#[test]
fn the_change_attribute_never_repeats_across_an_eviction() -> Result<()> {
    let ext4 = Ext4::new()?;
    let export = ext4.export();
    for other in ["x1", "x2", "x3", "x4"] {
        std::fs::create_dir(export.join(other))?;
    }
    let volume = Served::over(ext4.attach()?)?;
    // Room for two idle handles, so each LOOKUP below evicts the oldest.
    volume.export.set_handle_limit(2);
    let mut ops = volume.compound(ClientId(1));
    mkdir(&volume, &mut ops, "d")?;
    let id = volume.child(volume.root_id(), b"d")?;
    let mut states = vec![change_of_d(&volume)?];
    for _ in 0..MUTATIONS {
        mutate_d(&volume)?;
        states.push(change_of_d(&volume)?);
    }
    for other in ["x1", "x2", "x3", "x4"] {
        volume.child(volume.root_id(), other.as_bytes())?;
    }
    assert!(!volume.resident(id), "d was not evicted");
    // `d` did not change while it was evicted.
    assert_eq!(Some(change_of_d(&volume)?), states.last().copied());
    for _ in 0..MUTATIONS {
        mutate_d(&volume)?;
        states.push(change_of_d(&volume)?);
    }
    let mut unique = states.clone();
    unique.sort_unstable();
    unique.dedup();
    // One value per distinct state: initial, then each mutation, with the
    // eviction in the middle of them.
    assert_eq!(unique.len(), states.len(), "{states:?}");
    Ok(())
}
