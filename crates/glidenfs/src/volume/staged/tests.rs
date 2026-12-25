//! A server killed while it applies an owner's CREATE, between the staged
//! object and its rename, for each kind the owner's apply stages.
use super::*;
use crate::testing::{child, staged_names};
use crate::volume::ext4::Ext4;
use glidenfs_wire::{codec::Bytes, owner as wire};
use std::{os::unix::process::ExitStatusExt, path::Path};

const ROOT: &str = "GNFS_STAGED_OWNER_ROOT";
const KIND: &str = "GNFS_STAGED_OWNER_KIND";
const KINDS: [&str; 4] = ["folder", "symlink", "fifo", "socket"];

fn start(root: &Path) -> io::Result<Volume> {
    let held = VolumeRoot::open(root)?;
    let locked = LockedRoot::lock(held.tree)?;
    let mut volume = Volume::attach(locked, &held.private, 1, true, Shares::solo())?;
    volume.configure_recovery(b"scope")?;
    Ok(volume)
}

/// The owner's CREATE of `made` in the export's root.
fn create(volume: &Volume, kind: &str) -> Result<()> {
    let new = match kind {
        "folder" => wire::New::Folder {},
        "symlink" => wire::New::Symlink {
            target: Bytes(b"target"),
        },
        "fifo" => wire::New::Fifo {},
        _ => wire::New::Socket {},
    };
    let who = (
        0o755,
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    );
    let at = (volume.root.id, &volume.root.file);
    volume.create_whole(at, b"made", new, who, &[7; 24])?;
    Ok(())
}

/// The process to be killed; run alone it does nothing.
#[test]
fn killed_apply() -> Result<()> {
    let (Ok(root), Ok(kind)) = (std::env::var(ROOT), std::env::var(KIND)) else {
        return Ok(());
    };
    create(&start(Path::new(&root))?, &kind)?;
    Err(crate::status::SERVERFAULT)
}

// RFC 8881 §18.4.3 makes a CREATE one object or none. The owner's log is sent
// again after a restart, so the entry that was cut off must find nothing of
// itself and make one object.
#[test]
fn a_server_killed_between_an_owners_create_and_its_rename_leaves_nothing() -> Result<()> {
    let test = format!(
        "{}::killed_apply",
        module_path!().split_once("::").map_or("", |p| p.1)
    );
    for kind in KINDS {
        let disk = Ext4::new()?;
        let mount = disk.export().with_file_name("");
        let root = mount.join("staged");
        std::fs::create_dir_all(root.join("v000"))?;
        for name in [".glidenfs-key", ".glidenfs-epoch"] {
            std::fs::copy(mount.join(name), root.join(name))?;
        }
        let tree = root.join("v000");
        let at = root.to_str().ok_or(crate::status::SERVERFAULT)?;
        let env = [(ROOT, at), (KIND, kind), ("GLIDENFS_FAULT", "created=kill")];
        let status = child(&test, &env)?.wait()?;
        assert_eq!(status.signal(), Some(9), "{kind}");
        assert_eq!(staged_names(&tree)?.len(), 1, "{kind}: staged, not renamed");

        let volume = start(&root)?;
        assert_eq!(staged_names(&tree)?.len(), 0, "{kind}");
        assert!(tree.join("made").symlink_metadata().is_err(), "{kind}");
        create(&volume, kind)?;
        assert_eq!(std::fs::read_dir(&tree)?.count(), 1, "{kind}: one object");
    }
    Ok(())
}
