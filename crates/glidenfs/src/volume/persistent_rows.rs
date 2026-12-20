//! Persistent-mode tests for rows NF-11 and NA-14b of
//! `verify/audit/namespace.md`, on the loop-mounted ext4 fixture of
//! `volume/ext4.rs`. Every expectation comes from the RFC 8881 text quoted at
//! the test, never from what the code returns.
use super::ext4::Ext4;
use super::namespace_gaps::{create_dir, getattr_one, getfh, name, op};
use super::*;
use crate::status::{BADHANDLE, STALE};
use std::os::unix::fs::MetadataExt;

const OP_PUTFH: u32 = 22;
const OP_LOOKUP: u32 = 15;
/// fattr4 id of `change` (RFC 8881 §5.8.1.4).
const ATTR_CHANGE: u32 = 3;
/// Mutations of one directory, each a new state of it.
const MUTATIONS: usize = 5;

/// The change attribute of the export root.
fn change(volume: &Volume, ops: &mut Files<'_>) -> Result<u64> {
    ops.set(Handle::Real(volume.root.clone()));
    Input(&getattr_one(ops, ATTR_CHANGE)?.1).quad()
}

/// CREATE leaves the new directory as the current filehandle; make one in the root.
fn mkdir(volume: &Volume, ops: &mut Files<'_>, name: &str) -> Result<()> {
    ops.set(Handle::Real(volume.root.clone()));
    create_dir(ops, name.as_bytes(), &[], &[])?;
    Ok(())
}

fn at(volume: &Volume, ops: &mut Files<'_>, path: &[&[u8]]) -> Result<()> {
    ops.set(Handle::Real(volume.root.clone()));
    for part in path {
        op(ops, OP_LOOKUP, &name(part)?)?;
    }
    Ok(())
}

// RFC 8881 §4.2.2: "Once the server creates the filehandle for a file system
// object, the server MUST accept the same filehandle for the object for the
// lifetime of the object. If the server restarts, the NFS server MUST honor
// the same filehandle value as it did in the server's previous
// instantiation." Every kind of object, including one created through the
// protocol and one reached through a hard link, keeps its filehandle across a
// restart, and the handle names the same object. A handle of an object removed
// before the restart is "stale or invalid when the file system object is
// removed" (§4.2.2), here NFS4ERR_STALE (§15.1.2.7).
#[test]
fn persistent_filehandles_are_honored_after_a_restart() -> Result<()> {
    let ext4 = Ext4::new()?;
    let export = ext4.export();
    std::fs::write(export.join("file"), b"data")?;
    std::fs::create_dir_all(export.join("dir/sub"))?;
    std::os::unix::fs::symlink("file", export.join("link"))?;
    fs::mknodat(
        fs::CWD,
        export.join("fifo"),
        fs::FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )?;
    std::fs::write(export.join("doomed"), b"x")?;
    let paths: [&[&[u8]]; 7] = [
        &[],
        &[b"file"],
        &[b"dir"],
        &[b"dir", b"sub"],
        &[b"link"],
        &[b"fifo"],
        &[b"made"],
    ];
    let mut before = Vec::new();
    let doomed;
    {
        let volume = ext4.attach()?;
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Real(volume.root.clone()));
        create_dir(&mut ops, b"made", &[], &[])?;
        for path in paths {
            at(&volume, &mut ops, path)?;
            before.push(getfh(&mut ops)?);
        }
        at(&volume, &mut ops, &[b"doomed"])?;
        doomed = getfh(&mut ops)?;
        ops.set(Handle::Real(volume.root.clone()));
        op(&mut ops, 28, &name(b"doomed")?)?;
        std::fs::hard_link(export.join("file"), export.join("alias"))?;
    }
    let volume = ext4.attach()?;
    let mut ops = volume.compound(ClientId(1));
    for (path, id) in paths.iter().zip(&before) {
        op(&mut ops, OP_PUTFH, &name(id)?)?;
        assert_eq!(&getfh(&mut ops)?, id, "{path:?}");
        let mut expected = export.clone();
        expected.extend(path.iter().map(|p| std::str::from_utf8(p).unwrap_or("")));
        let Handle::Real(node) = ops.handle()? else {
            return Err(BADHANDLE);
        };
        assert_eq!(
            node.key.1,
            std::fs::symlink_metadata(&expected)?.ino(),
            "{path:?}"
        );
    }
    assert_eq!(op(&mut ops, OP_PUTFH, &name(&doomed)?).err(), Some(STALE));
    // The hard link made while the server was down is the same object.
    at(&volume, &mut ops, &[b"alias"])?;
    assert_eq!(Some(&getfh(&mut ops)?), before.get(1), "hard link");
    Ok(())
}

// RFC 8881 §5.8.1.4: the change attribute is "a value created by the server
// that the client can use to determine if file data, directory contents, or
// attributes of the object have been modified", and §10.2: it "is guaranteed
// to change for each update to the file". A client holding value c for one
// state of a directory compares it with the value it reads later; if the
// directory is in a different state and the server reports c again, the client
// keeps stale contents. So across a restart a new state must not take any value
// the directory had before: the values of every state of the directory, before
// and after, are pairwise distinct.
#[test]
fn the_change_attribute_never_repeats_across_a_restart() -> Result<()> {
    let ext4 = Ext4::new()?;
    let mut seen = Vec::new();
    {
        let volume = ext4.attach()?;
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Real(volume.root.clone()));
        seen.push(change(&volume, &mut ops)?);
        for i in 0..MUTATIONS {
            mkdir(&volume, &mut ops, &format!("before{i}"))?;
            seen.push(change(&volume, &mut ops)?);
        }
    }
    let volume = ext4.attach()?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Real(volume.root.clone()));
    let restarted = change(&volume, &mut ops)?;
    // The directory did not change in the restart: the last value may stand.
    let last = seen.last().copied();
    assert!(
        Some(restarted) == last || !seen.contains(&restarted),
        "after the restart the directory reports {restarted}, a value of an earlier state: {seen:?}"
    );
    let mut states = seen.clone();
    for i in 0..MUTATIONS {
        mkdir(&volume, &mut ops, &format!("after{i}"))?;
        states.push(change(&volume, &mut ops)?);
    }
    let mut unique = states.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), states.len(), "{states:?}");
    drop(ops);
    drop(volume);
    the_change_attribute_never_repeats_across_an_eviction(&ext4)
}

/// The change attribute of the child directory `d` of the root, read through
/// a compound of its own so that no handle of `d` outlives the call.
fn change_of_d(volume: &Volume) -> Result<u64> {
    let mut ops = volume.compound(ClientId(1));
    at(volume, &mut ops, &[b"d"])?;
    Input(&getattr_one(&mut ops, ATTR_CHANGE)?.1).quad()
}

/// Make one entry in `d`, a new state of `d`.
fn mutate_d(volume: &Volume) -> Result<()> {
    let mut ops = volume.compound(ClientId(1));
    at(volume, &mut ops, &[b"d"])?;
    let entry = format!("e{}", random::<4>()?.map(|b| format!("{b:02x}")).concat());
    create_dir(&mut ops, entry.as_bytes(), &[], &[])?;
    Ok(())
}

// NA-14b, eviction half. RFC 8881 §5.8.1.4 and §10.2 as above: two different
// states of one directory must never report the same change value, whether or
// not the server dropped its handle for the directory in between. Mutate `d`,
// push it out of the handle table, mutate it again within the same ext4
// timestamp tick, and compare every state's value. Run from the restart test
// (one test, both halves, NA-14b). This half passed before the epoch scheme:
// it fails if an evicted object reseeds instead of resuming.
fn the_change_attribute_never_repeats_across_an_eviction(ext4: &Ext4) -> Result<()> {
    let export = ext4.export();
    for other in ["x1", "x2", "x3", "x4"] {
        std::fs::create_dir(export.join(other))?;
    }
    let volume = ext4.attach()?;
    // Room for two idle handles, so each LOOKUP below evicts the oldest.
    lock(&volume.handles)?.limit = 2;
    let mut ops = volume.compound(ClientId(1));
    mkdir(&volume, &mut ops, "d")?;
    drop(ops);
    let id = volume.open_child(&volume.root, b"d")?.id.clone();
    let mut states = vec![change_of_d(&volume)?];
    for _ in 0..MUTATIONS {
        mutate_d(&volume)?;
        states.push(change_of_d(&volume)?);
    }
    for other in ["x1", "x2", "x3", "x4"] {
        volume.open_child(&volume.root, other.as_bytes())?;
    }
    assert!(volume.pinned(&id)?.is_none(), "d was not evicted");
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
