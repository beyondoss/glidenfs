//! Handles a server did not give: a client that guesses, another volume's, and
//! ones carrying a good check over an object no handle may name. Then the
//! other side: the ones it did give stay good whatever the names do.
use super::namespace::{named, raw};
use super::*;
use crate::identity::{Owned, act_as_owners};
use crate::status::{BADHANDLE, STALE};
use crate::volume::ext4::Ext4;
use glidenfs_kernels::{claim::PortPolicy, identity::Policy};
use std::os::unix::fs::MetadataExt;

const OP_GETFH: u32 = 10;
const OP_LOOKUP: u32 = 15;

/// The status of a GETATTR of the object `fh` names.
fn status(f: &Fixture, p: &mut Peer, fh: &[u8]) -> Result<u32> {
    Ok(f.at(p, Place::Handle(fh), &getattr_change())?.status)
}

/// The inode and generation a handle carries.
fn native(handle: &[u8]) -> Result<[u8; 8]> {
    handle.first_chunk().copied().ok_or(BAD_XDR)
}

// RFC 8881 §4.2.2 and §15.1.2.1: a filehandle is what this server made; bytes
// that are not are refused. Every single changed bit, another volume's handle
// and a truncated one.
#[test]
fn a_handle_this_volume_did_not_make_is_refused() -> Result<()> {
    let (f, other) = (Fixture::new()?, Fixture::new()?);
    fs::write(f.root.join("a"), b"")?;
    fs::write(other.root.join("a"), b"")?;
    let (mut p, mut q) = (f.caller(true)?, other.caller(true)?);
    let good = f.handle_of(&mut p, b"a")?;
    let reply = f.at_all(&mut p, Place::Root, &[&raw(OP_GETFH, &[])])?;
    let mut x = Input(reply.results.get(8..).ok_or(BAD_XDR)?);
    let root = x.opaque(128)?.to_vec();
    for (label, of) in [("a file's", &good), ("the root's", &root)] {
        for bit in 0..of.len() * 8 {
            let mut forged = of.clone();
            *forged.get_mut(bit / 8).ok_or(BAD_XDR)? ^= 1 << (bit % 8);
            assert_eq!(status(&f, &mut p, &forged)?, STALE.0, "{label} bit {bit}");
        }
    }
    let foreign = other.handle_of(&mut q, b"a")?;
    assert_eq!(status(&f, &mut p, &foreign)?, STALE.0, "another volume's");
    let short = good.get(..good.len() - 1).ok_or(BAD_XDR)?;
    assert_eq!(status(&f, &mut p, short)?, BADHANDLE.0, "truncated");
    assert_eq!(status(&f, &mut p, &good)?, 0, "the one given");
    Ok(())
}

// RFC 8881 §4.2.2: a handle names one object. ext4 takes generation 0 as any
// generation, and inode 2 is the volume root, whose mode decides who may reach
// the clients' files: neither opens, even under a good check.
#[test]
fn a_well_checked_handle_of_the_wrong_object_is_refused() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("a"), b"")?;
    let mut p = f.caller(true)?;
    let good = f.handle_of(&mut p, b"a")?;
    let inode: [u8; 4] = native(&good)?.first_chunk().copied().ok_or(BAD_XDR)?;
    let mut any_generation = [0; 8];
    any_generation
        .get_mut(..4)
        .ok_or(BAD_XDR)?
        .copy_from_slice(&inode);
    let mut volume_root = [0; 8];
    volume_root
        .get_mut(..4)
        .ok_or(BAD_XDR)?
        .copy_from_slice(&2u32.to_le_bytes());
    for (label, object) in [("generation 0", any_generation), ("the root", volume_root)] {
        let forged = f.export.volume.seal_for_test(object)?;
        assert_eq!(status(&f, &mut p, &forged)?, STALE.0, "{label}");
    }
    Ok(())
}

/// A server over the ext4 export, as a start would make it.
fn attach(ext4: &Ext4) -> Result<Fixture> {
    let root = std::env::temp_dir().join(format!(
        "glidenfs-forged-{:x}",
        u64::from_be_bytes(random()?)
    ));
    fs::create_dir(&root)?;
    Ok(Fixture {
        root,
        export: crate::testing::export(ext4.attach()?)?.into(),
        disk: None,
    })
}

// RFC 8881 §4.2.2: "the NFS server MUST honor the same filehandle value as it
// did in the server's previous instantiation". Nothing is recorded per name, so
// a rename, a new link and the loss of the first name change nothing; only the
// loss of the last one makes it stale.
#[test]
fn a_handle_outlives_renames_and_links_across_a_restart() -> Result<()> {
    let ext4 = Ext4::new()?;
    let export = ext4.export();
    fs::write(export.join("a"), b"x")?;
    let first = attach(&ext4)?;
    let mut p = first.caller(true)?;
    let getfh = raw(OP_GETFH, &[]);
    let reply = first.at_all(&mut p, Place::Root, &[&named(OP_LOOKUP, b"a")?, &getfh])?;
    let mut x = Input(reply.results.get(16..).ok_or(BAD_XDR)?);
    let handle = x.opaque(128)?.to_vec();
    drop(first);
    fs::rename(export.join("a"), export.join("b"))?;
    fs::hard_link(export.join("b"), export.join("c"))?;
    fs::remove_file(export.join("b"))?;
    let second = attach(&ext4)?;
    let mut p = second.caller(true)?;
    assert_eq!(status(&second, &mut p, &handle)?, 0, "by its last name");
    drop(second);
    fs::remove_file(export.join("c"))?;
    let third = attach(&ext4)?;
    let mut p = third.caller(true)?;
    assert_eq!(status(&third, &mut p, &handle)?, STALE.0, "no name left");
    Ok(())
}

/// The inode and generation of `file`, as ext4 names it.
fn named_by_the_disk(file: &std::path::Path) -> Result<[u8; 8]> {
    let dir = fs::File::open(file.parent().ok_or(BAD_XDR)?)?;
    let name = std::path::Path::new(file.file_name().ok_or(BAD_XDR)?);
    let (handle, _) = name_to_handle_at::name_to_handle_at(&dir, name, 0)?;
    native(&handle.handle)
}

// RFC 8881 §4.2.2: a handle names one object, and §15.1.2.7: one the server no
// longer has is NFS4ERR_STALE. An 8-byte handle (inode and generation) is all a
// client has after a remount. It opens that file of this volume, answering with
// the usual handle, and nothing else: not another generation, not "any"
// generation, not the volume root, not another volume's, and not the file that
// took a removed file's inode number.
#[test]
fn a_bare_handle_opens_only_the_live_file_it_names() -> Result<()> {
    let (ext4, other) = (Ext4::new()?, Ext4::new()?);
    let file = ext4.export().join("a");
    fs::write(&file, b"")?;
    fs::write(other.export().join("a"), b"")?;
    let bare = named_by_the_disk(&file)?;
    let foreign = named_by_the_disk(&other.export().join("a"))?;

    let server = attach(&ext4)?;
    let mut p = server.caller(true)?;
    let reply = server.at(&mut p, Place::Handle(&bare), &raw(OP_GETFH, &[]))?;
    assert_eq!(reply.status, 0, "the file named");
    let full = Input(&reply.body).opaque(128)?.to_vec();
    assert_eq!(full, server.handle_of(&mut p, b"a")?, "the usual handle");
    drop(server);

    let server = attach(&ext4)?;
    let mut p = server.caller(true)?;
    let [i0, i1, i2, i3, g0, g1, g2, g3] = bare;
    let refused = [
        ("another generation", [i0, i1, i2, i3, g0 ^ 1, g1, g2, g3]),
        ("any generation", [i0, i1, i2, i3, 0, 0, 0, 0]),
        ("the volume root", [2, 0, 0, 0, g0, g1, g2, g3]),
        ("another volume's", foreign),
    ];
    for (label, forged) in refused {
        assert_eq!(status(&server, &mut p, &forged)?, STALE.0, "{label}");
    }
    assert_eq!(server.export.volume.bare_stale.get(), 4, "each is counted");
    drop(server);

    let inode = fs::metadata(&file)?.ino();
    fs::remove_file(&file)?;
    let mut reused = false;
    for n in 0..4096 {
        let next = ext4.export().join(format!("next{n}"));
        fs::write(&next, b"")?;
        if fs::metadata(&next)?.ino() == inode {
            reused = true;
            break;
        }
    }
    assert!(reused, "no file took the inode number: nothing was tested");
    let server = attach(&ext4)?;
    let mut p = server.caller(true)?;
    assert_eq!(status(&server, &mut p, &bare)?, STALE.0, "number reused");
    Ok(())
}

/// Marks the child process: root, and confined as a server is.
const CHILD: &str = "GLIDENFS_BARE_PRIVATE_CHILD";
const NAME: &str =
    "nfs::tests::volume::forged::a_bare_handle_never_opens_a_file_outside_the_exports_ids";

// RFC 8881 §4.2.2: nothing outside the export is reachable. The server's own
// files are on the same file system and owned by the private id, outside every
// export's ids: naming one by inode and generation is NFS4ERR_STALE.
#[test]
fn a_bare_handle_never_opens_a_file_outside_the_exports_ids() -> Result<()> {
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new("sudo")
            .args(["-n", "env", &format!("{CHILD}=1")])
            .arg(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture"])
            .status()?;
        assert!(status.success(), "child: {status}");
        return Ok(());
    }
    let f = Fixture::new()?;
    let (inside, private) = (f.root.join("a"), f.root.join("key"));
    fs::write(&inside, b"")?;
    fs::write(&private, b"")?;
    // Starts the open helper while this process is not yet confined.
    let warm = f.root.join("warm");
    fs::write(&warm, b"")?;
    let warm = named_by_the_disk(&warm)?;
    let owner = glidenfs_kernels::identity::PRIVATE;
    std::os::unix::fs::chown(&private, Some(owner), Some(owner))?;
    let (inside, private) = (named_by_the_disk(&inside)?, named_by_the_disk(&private)?);
    let mut p = f.caller(true)?;
    assert_eq!(status(&f, &mut p, &warm)?, 0, "the helper");
    act_as_owners(Owned {
        policy: Policy {
            window: 1 << 16,
            root_squash: false,
            forced: None,
        },
        ports: PortPolicy::Privileged,
    })?;
    // Not this thread: the main one may not switch.
    std::thread::scope(|scope| {
        scope
            .spawn(|| -> Result<()> {
                assert_eq!(status(&f, &mut p, &inside)?, 0, "control");
                assert_eq!(status(&f, &mut p, &private)?, STALE.0, "the server's own");
                Ok(())
            })
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}
