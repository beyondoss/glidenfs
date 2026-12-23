//! Handles a server did not give: a client that guesses, another volume's, and
//! ones carrying a good check over an object no handle may name. Then the
//! other side: the ones it did give stay good whatever the names do.
use super::namespace::{named, raw};
use super::*;
use crate::status::{BADHANDLE, STALE};
use crate::volume::ext4::Ext4;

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
        export: crate::testing::export(ext4.attach()?)?,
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
