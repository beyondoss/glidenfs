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
    Ok(())
}
