//! Persistent-mode rows NF-11 and NA-14b of `verify/audit/namespace.md`
//! through COMPOUND, on the loop-mounted ext4 fixture of `volume/ext4.rs`.
//! A restart is a new `Volume` attached to the same store. Every expectation
//! comes from the RFC 8881 text quoted at the test.
use super::names::create_dir;
use super::namespace::{named, raw};
use super::*;
use crate::status::STALE;
use crate::volume::ext4::Ext4;

const OP_GETFH: u32 = 10;
const OP_LOOKUP: u32 = 15;
const OP_REMOVE: u32 = 28;
/// fattr4 `fileid` (attribute 20).
const ATTR_FILEID: u32 = 1 << 20;
/// Mutations of one directory, each a new state of it.
const MUTATIONS: usize = 5;

/// A server over the ext4 export, serving it as a restart would: a new
/// `Volume` on the same store, its own scratch directory for the fixture.
fn attach(ext4: &Ext4) -> Result<Fixture> {
    let root = std::env::temp_dir().join(format!(
        "glidenfs-persist-{:x}",
        u64::from_be_bytes(random()?)
    ));
    fs::create_dir(&root)?;
    Ok(Fixture {
        root,
        export: Export {
            sessions: Sessions::new()?,
            volume: ext4.attach()?,
        },
    })
}

/// The filehandle at `path` below the export.
fn fh_at(f: &Fixture, p: &mut Peer, path: &[&[u8]]) -> Result<Vec<u8>> {
    let lookups = path
        .iter()
        .map(|part| named(OP_LOOKUP, part))
        .collect::<Result<Vec<_>>>()?;
    let getfh = raw(OP_GETFH, &[]);
    let mut ops: Vec<&Output> = lookups.iter().collect();
    ops.push(&getfh);
    let reply = f.at_all(p, Place::Root, &ops)?;
    assert_eq!(reply.status, 0, "GETFH at {path:?}");
    // Each LOOKUP result is its opcode and status; GETFH's follows.
    let mut x = Input(reply.results.get(8 * path.len() + 8..).ok_or(BAD_XDR)?);
    Ok(x.opaque(128)?.to_vec())
}

/// The fileid of the object `fh` names, `None` when PUTFH refuses it.
fn fileid_of(f: &Fixture, p: &mut Peer, fh: &[u8]) -> Result<std::result::Result<u64, u32>> {
    let mut a = Output::default();
    a.words(&[OP_GETATTR, 1, ATTR_FILEID]);
    let reply = f.at(p, Place::Handle(fh), &a)?;
    if reply.status != 0 {
        return Ok(Err(reply.status));
    }
    let mut x = Input(&reply.body);
    x.word()?;
    x.word()?;
    Ok(Ok(Input(x.opaque(8)?).quad()?))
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
fn nf_persistent_filehandles_are_honored_after_a_restart() -> Result<()> {
    let ext4 = Ext4::new()?;
    let export = ext4.export();
    fs::write(export.join("file"), b"data")?;
    fs::create_dir_all(export.join("dir/sub"))?;
    std::os::unix::fs::symlink("file", export.join("link"))?;
    let status = std::process::Command::new("mkfifo")
        .arg(export.join("fifo"))
        .status()?;
    assert!(status.success(), "mkfifo");
    fs::write(export.join("doomed"), b"x")?;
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
        let f = attach(&ext4)?;
        let mut p = f.caller(true)?;
        let made = f.at(&mut p, Place::Root, &create_dir(b"made", &[], &[])?)?;
        assert_eq!(made.status, 0, "CREATE made");
        for path in paths {
            let fh = fh_at(&f, &mut p, path)?;
            let id = fileid_of(&f, &mut p, &fh)?;
            before.push((fh, id.map_err(Status)?));
        }
        doomed = fh_at(&f, &mut p, &[b"doomed"])?;
        let removed = f.at(&mut p, Place::Root, &named(OP_REMOVE, b"doomed")?)?;
        assert_eq!(removed.status, 0, "REMOVE doomed");
        fs::hard_link(export.join("file"), export.join("alias"))?;
    }
    let f = attach(&ext4)?;
    let mut p = f.caller(true)?;
    for (path, (fh, fileid)) in paths.iter().zip(&before) {
        let got = f.at(&mut p, Place::Handle(fh), &raw(OP_GETFH, &[]))?;
        assert_eq!(got.status, 0, "{path:?}");
        assert_eq!(&Input(&got.body).opaque(128)?, &&fh[..], "{path:?}");
        assert_eq!(fileid_of(&f, &mut p, fh)?, Ok(*fileid), "{path:?}");
    }
    assert_eq!(
        fileid_of(&f, &mut p, &doomed)?,
        Err(STALE.0),
        "removed object"
    );
    // The hard link made while the server was down is the same object.
    let alias = fh_at(&f, &mut p, &[b"alias"])?;
    assert_eq!(Some(&alias), before.get(1).map(|(fh, _)| fh), "hard link");
    Ok(())
}

/// The change attribute of the export root.
fn change(f: &Fixture, p: &mut Peer) -> Result<u64> {
    let reply = f.at(p, Place::Root, &getattr_change())?;
    assert_eq!(reply.status, 0, "GETATTR change");
    change_of(&reply)
}

/// One more directory in the export root, a new state of it.
fn mkdir(f: &Fixture, p: &mut Peer, name: &str) -> Result<()> {
    let made = f.at(p, Place::Root, &create_dir(name.as_bytes(), &[], &[])?)?;
    assert_eq!(made.status, 0, "CREATE {name}");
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
fn na_14b_the_change_attribute_never_repeats_across_a_restart() -> Result<()> {
    let ext4 = Ext4::new()?;
    let mut seen = Vec::new();
    {
        let f = attach(&ext4)?;
        let mut p = f.caller(true)?;
        seen.push(change(&f, &mut p)?);
        for i in 0..MUTATIONS {
            mkdir(&f, &mut p, &format!("before{i}"))?;
            seen.push(change(&f, &mut p)?);
        }
    }
    let f = attach(&ext4)?;
    let mut p = f.caller(true)?;
    let restarted = change(&f, &mut p)?;
    // The directory did not change in the restart: the last value may stand.
    let last = seen.last().copied();
    assert!(
        Some(restarted) == last || !seen.contains(&restarted),
        "after the restart the directory reports {restarted}, a value of an earlier state: {seen:?}"
    );
    let mut states = seen.clone();
    for i in 0..MUTATIONS {
        mkdir(&f, &mut p, &format!("after{i}"))?;
        states.push(change(&f, &mut p)?);
    }
    let mut unique = states.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), states.len(), "{states:?}");
    Ok(())
}
