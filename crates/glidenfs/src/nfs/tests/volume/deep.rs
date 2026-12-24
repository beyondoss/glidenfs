//! Objects whose path is longer than the kernel will print (PATH_MAX), and
//! containment of what the host moves out of the export (audit 7b3490ae,
//! finding 6).
use super::escape::Escape;
use super::namespace::{named, raw};
use super::*;
use crate::status::STALE;
use rustix::fs::{self as rfs, AtFlags, Mode, OFlags};
use std::fs::File;

const OP_GETFH: u32 = 10;
const OP_LOOKUP: u32 = 15;
const OP_LOOKUPP: u32 = 16;
const OP_REMOVE: u32 = 28;
/// Levels of 250-byte names: well past the 4,096 bytes procfs prints.
const LEVELS: usize = 20;
const NAME: [u8; 250] = [b'd'; 250];

fn open_dir(at: &File, name: &[u8]) -> Result<File> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    Ok(rfs::openat(at, name, flags, Mode::empty())?.into())
}

/// `LEVELS` nested directories under `root` and a file `leaf` in the last one.
/// The descriptors, outermost first: the paths are too long to open by.
fn plant(root: &std::path::Path) -> Result<Vec<File>> {
    let mut here = File::open(root)?;
    let mut levels = Vec::new();
    for _ in 0..LEVELS {
        rfs::mkdirat(&here, &NAME[..], Mode::from_raw_mode(0o755))?;
        here = open_dir(&here, &NAME)?;
        levels.push(here.try_clone()?);
    }
    let flags = OFlags::CREATE | OFlags::WRONLY | OFlags::CLOEXEC;
    drop(rfs::openat(
        &here,
        "leaf",
        flags,
        Mode::from_raw_mode(0o644),
    )?);
    Ok(levels)
}

/// The filehandle of `name` in the directory `dir`.
fn child(f: &Fixture, p: &mut Peer, dir: Place<'_>, name: &[u8]) -> Result<Vec<u8>> {
    let reply = f.at_all(p, dir, &[&named(OP_LOOKUP, name)?, &raw(OP_GETFH, &[])])?;
    assert_eq!(reply.status, 0, "LOOKUP and GETFH");
    // LOOKUP's opcode and status, then GETFH's and its handle.
    let mut x = Input(reply.results.get(16..).ok_or(BAD_XDR)?);
    Ok(x.opaque(128)?.to_vec())
}

/// The handles of the planted directories, outermost first, and of `leaf`.
fn walk(f: &Fixture, p: &mut Peer) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
    let mut dirs: Vec<Vec<u8>> = Vec::new();
    for _ in 0..LEVELS {
        let at = dirs.last().map_or(Place::Root, |h| Place::Handle(h));
        let next = child(f, p, at, &NAME)?;
        dirs.push(next);
    }
    let last = dirs.last().ok_or(BAD_XDR)?;
    let leaf = child(f, p, Place::Handle(last), b"leaf")?;
    Ok((dirs, leaf))
}

fn status(f: &Fixture, p: &mut Peer, at: &[u8], op: &Output) -> Result<u32> {
    Ok(f.at(p, Place::Handle(at), op)?.status)
}

// RFC 8881 §4.2.2: a filehandle names its object while the object exists;
// §15.1.2.7 NFS4ERR_STALE is for one that "refers to an object that no longer
// exists" here. Depth is not a reason: every object the client built stays
// usable by handle, resident or not, LOOKUPP included, and the client can
// remove the whole tree again.
#[test]
fn an_object_deeper_than_path_max_is_used_and_removed_by_handle() -> Result<()> {
    for limit in [None, Some(2)] {
        let f = Fixture::new()?;
        let _levels = plant(&f.root)?;
        if let Some(limit) = limit {
            f.export.set_handle_limit(limit);
        }
        let mut p = f.caller_sized(true, 8192, 4096)?;
        let (dirs, leaf) = walk(&f, &mut p)?;
        for (depth, dir) in dirs.iter().enumerate() {
            let got = status(&f, &mut p, dir, &getattr_change())?;
            assert_eq!(got, 0, "GETATTR at depth {depth}, limit {limit:?}");
        }
        let got = status(&f, &mut p, &leaf, &getattr_change())?;
        assert_eq!(got, 0, "GETATTR of the file, limit {limit:?}");
        let [.., parent, last] = dirs.as_slice() else {
            return Err(BAD_XDR);
        };
        let up = f.at_all(
            &mut p,
            Place::Handle(last),
            &[&raw(OP_LOOKUPP, &[]), &raw(OP_GETFH, &[])],
        )?;
        assert_eq!(up.status, 0, "LOOKUPP, limit {limit:?}");
        let mut x = Input(up.results.get(16..).ok_or(BAD_XDR)?);
        assert_eq!(x.opaque(128)?, parent.as_slice(), "LOOKUPP's parent");

        let got = status(&f, &mut p, last, &named(OP_REMOVE, b"leaf")?)?;
        assert_eq!(got, 0, "REMOVE of the file");
        for dir in dirs.iter().rev().skip(1) {
            let got = status(&f, &mut p, dir, &named(OP_REMOVE, &NAME)?)?;
            assert_eq!(got, 0, "REMOVE of a deep directory");
        }
        assert_eq!(
            f.at(&mut p, Place::Root, &named(OP_REMOVE, &NAME)?)?.status,
            0
        );
        assert_eq!(fs::read_dir(&f.root)?.count(), 0, "nothing left");
    }
    Ok(())
}

// RFC 8881 §15.1.2.7 and §4.2.2: a directory the host moved out of the export
// is not in this file system any more, however long its path is: a deep tree
// moved out whole answers STALE. A file has no path to test once it is opened
// by its handle, so one the host moved keeps answering the client that holds
// its handle (ARCHITECTURE.md, "Filehandles").
#[test]
fn a_deep_object_moved_out_of_the_export_is_stale() -> Result<()> {
    let e = Escape::new()?;
    let f = &e.f;
    let levels = plant(&f.root)?;
    let mut p = f.caller_sized(true, 8192, 4096)?;
    let (dirs, leaf) = walk(f, &mut p)?;
    let [.., last] = dirs.as_slice() else {
        return Err(BAD_XDR);
    };
    let outside = File::open(&e.outside)?;
    let holding = levels.last().ok_or(BAD_XDR)?;
    rfs::renameat(holding, "leaf", &outside, "leaf")?;
    let got = status(f, &mut p, &leaf, &getattr_change())?;
    assert_eq!(got, 0, "the file moved out is still the object");
    assert_eq!(
        status(f, &mut p, last, &getattr_change())?,
        0,
        "its directory"
    );

    let top = std::str::from_utf8(&NAME).map_err(std::io::Error::other)?;
    fs::rename(f.root.join(top), e.outside.join("tree"))?;
    for (depth, dir) in dirs.iter().enumerate() {
        let got = status(f, &mut p, dir, &getattr_change())?;
        assert_eq!(got, STALE.0, "depth {depth}");
        let got = status(f, &mut p, dir, &raw(OP_LOOKUPP, &[]))?;
        assert_eq!(got, STALE.0, "LOOKUPP at depth {depth}");
    }
    assert!(
        rfs::statat(&outside, "leaf", AtFlags::empty()).is_ok(),
        "nothing outside was touched"
    );
    Ok(())
}

// The same guarantee for a handle that has to be opened again: the directory
// above it was moved out, and the walk up from it does not reach the export.
#[test]
fn a_cold_handle_below_a_moved_out_directory_is_stale() -> Result<()> {
    let e = Escape::new()?;
    let f = &e.f;
    fs::create_dir(f.root.join("dir"))?;
    fs::create_dir(f.root.join("dir/child"))?;
    fs::write(f.root.join("other"), b"")?;
    f.export.set_handle_limit(2);
    let mut p = f.caller(true)?;
    let dir = child(f, &mut p, Place::Root, b"dir")?;
    let cold = child(f, &mut p, Place::Handle(&dir), b"child")?;
    // Evicts the directory, then, looking the directory up again, the child.
    child(f, &mut p, Place::Root, b"other")?;
    assert_eq!(child(f, &mut p, Place::Root, b"dir")?, dir);
    fs::rename(f.root.join("dir"), e.outside.join("dir"))?;
    assert_eq!(status(f, &mut p, &cold, &getattr_change())?, STALE.0);
    Ok(())
}
