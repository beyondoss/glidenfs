//! A server killed inside a CREATE. No private name of its run outlives it,
//! and the client's resend finds one object. The server is a real process
//! killed at the `created` fault: after the object is made, before anything
//! more is done with it.
#![cfg(feature = "fixture")]
use super::*;
use crate::status::EXIST;
use crate::{
    export::Start,
    testing::{Child, child, staged_names},
    volume::{LockedRoot, Shares, VolumeRoot, ext4::Ext4},
};
use std::{os::unix::process::ExitStatusExt, path::Path, time::Duration};

const OP_CREATE: u32 = 6;
const NF4DIR: u32 = 2;
const NF4LNK: u32 = 5;
const NF4FIFO: u32 = 7;
/// The variables that hand the child its volume and what to create.
const ROOT: &str = "GNFS_STAGED_ROOT";
const KIND: &str = "GNFS_STAGED_KIND";

/// What is created. The first two need one call; the others are staged.
#[derive(Clone, Copy, Debug)]
enum Kind {
    Folder,
    Symlink,
    /// A folder whose times are asked for: set after it is made.
    TimedFolder,
    Fifo,
}

const KINDS: [Kind; 4] = [Kind::Folder, Kind::Symlink, Kind::TimedFolder, Kind::Fifo];

impl Kind {
    fn one_call(self) -> bool {
        matches!(self, Self::Folder | Self::Symlink)
    }

    /// CREATE of `name` with a mode, and for a timed folder
    /// time_modify_set (54) to the server's time.
    fn create(self, name: &[u8]) -> Result<Output> {
        let mut a = Output::default();
        a.word(OP_CREATE);
        match self {
            Self::Folder | Self::TimedFolder => a.word(NF4DIR),
            Self::Symlink => {
                a.word(NF4LNK);
                a.opaque(b"target")?;
            }
            Self::Fifo => a.word(NF4FIFO),
        }
        a.opaque(name)?;
        let timed = matches!(self, Self::TimedFolder);
        a.words(&[2, 0, if timed { 2 | 1 << 22 } else { 2 }]);
        let mut values = 0o755_u32.to_be_bytes().to_vec();
        if timed {
            values.extend_from_slice(&0_u32.to_be_bytes());
        }
        a.opaque(&values)?;
        Ok(a)
    }
}

/// A recovery volume as a new one is: the tree, the key and the epoch.
fn volume(disk: &Ext4) -> Result<PathBuf> {
    let mount = disk.export().with_file_name("");
    let root = mount.join("staged");
    fs::create_dir_all(root.join("v000"))?;
    for name in [".glidenfs-key", ".glidenfs-epoch"] {
        fs::copy(mount.join(name), root.join(name))?;
    }
    Ok(root)
}

/// A server start over `root`, as the launcher's: the tree locked, attached,
/// recovery read, then served.
fn start(root: &Path) -> Result<Fixture> {
    let held = VolumeRoot::open(root)?;
    let locked = LockedRoot::lock(held.tree)?;
    let mut volume = Volume::attach(locked, &held.private, 1, true, Shares::solo())?;
    volume.configure_recovery(b"scope")?;
    let members = crate::testing::members();
    let start = Start {
        token: None,
        security: b"scope",
        members: &members,
    };
    let export = Export::new(volume, crate::export::REPLAY_BYTES, start)?;
    Ok(Fixture {
        root: PathBuf::new(),
        export: export.into(),
        disk: None,
    })
}

/// The process to be killed; run alone it does nothing.
#[test]
fn killed_server() -> Result<()> {
    let (Ok(root), Ok(kind)) = (std::env::var(ROOT), std::env::var(KIND)) else {
        return Ok(());
    };
    let kind = KINDS
        .into_iter()
        .find(|k| format!("{k:?}") == kind)
        .ok_or(BAD_XDR)?;
    let server = start(Path::new(&root))?;
    let mut peer = server.caller(true)?;
    server.on(&mut peer, b"", &kind.create(b"made")?)?;
    Err(SERVERFAULT)
}

fn killed_in(root: &Path, kind: Kind, fault: &str) -> Result<Child> {
    let test = format!(
        "{}::killed_server",
        module_path!().split_once("::").map_or("", |p| p.1)
    );
    let root = root.to_str().ok_or(SERVERFAULT)?;
    let kind = format!("{kind:?}");
    Ok(child(
        &test,
        &[(ROOT, root), (KIND, &kind), ("GLIDENFS_FAULT", fault)],
    )?)
}

// RFC 8881 §18.4.3: CREATE of a name that exists is NFS4ERR_EXIST. A server
// killed inside a CREATE leaves either the object under the name asked, which
// a resend then finds (as it would after nfsd's restart, whose reply cache is
// gone), or nothing, and the resend makes it. Never a second object, and no
// name that no client can see.
#[test]
fn a_server_killed_inside_a_create_leaves_no_private_name() -> Result<()> {
    for kind in KINDS {
        let disk = Ext4::new()?;
        let root = volume(&disk)?;
        let status = killed_in(&root, kind, "created=kill")?.wait()?;
        assert_eq!(status.signal(), Some(9), "{kind:?}");

        let server = start(&root)?;
        let tree = root.join("v000");
        assert_eq!(staged_names(&tree)?, Vec::<PathBuf>::new(), "{kind:?}");
        let made = tree.join("made");
        assert_eq!(made.symlink_metadata().is_ok(), kind.one_call(), "{kind:?}");

        let mut peer = server.caller(true)?;
        let want = if kind.one_call() { EXIST.0 } else { 0 };
        server.expect(&mut peer, b"", &kind.create(b"made")?, want, "the resend")?;
        assert!(made.symlink_metadata().is_ok(), "{kind:?}");
        assert_eq!(fs::read_dir(&tree)?.count(), 1, "{kind:?}: one object");
    }
    Ok(())
}

// A server that is running holds the tree, so a second start over it is
// refused and takes nothing of the first one's away.
#[test]
fn a_running_server_keeps_its_staged_name() -> Result<()> {
    let disk = Ext4::new()?;
    let root = volume(&disk)?;
    let ready = root.join("ready");
    let fault = format!("created=stall:{}", ready.display());
    let mut running = killed_in(&root, Kind::Fifo, &fault)?;
    while !ready.exists() {
        assert!(running.try_wait()?.is_none(), "ended before the seam");
        std::thread::sleep(Duration::from_millis(10));
    }
    let tree = root.join("v000");
    assert_eq!(staged_names(&tree)?.len(), 1);
    assert!(start(&root).is_err(), "a second server started");
    assert_eq!(staged_names(&tree)?.len(), 1, "its name was taken away");
    running.kill()?;
    running.wait()?;
    start(&root)?;
    assert_eq!(staged_names(&tree)?.len(), 0);
    Ok(())
}

// The record is bounded and needs no room to be left: slots are used again,
// and a volume with no inode left refuses a create that would stage, makes
// nothing and still serves.
#[test]
fn the_record_does_not_grow_and_a_full_volume_fails_the_create_alone() -> Result<()> {
    let disk = Ext4::new()?;
    let root = volume(&disk)?;
    let tree = root.join("v000");
    let records = root.join(".glidenfs-staged");
    {
        let server = start(&root)?;
        let mut peer = server.caller(true)?;
        for n in 0..50 {
            let name = format!("f{n}");
            server.expect(
                &mut peer,
                b"",
                &Kind::Fifo.create(name.as_bytes())?,
                0,
                "CREATE",
            )?;
        }
        assert_eq!(fs::read_dir(&records)?.count(), 1, "one slot, used again");
    }
    fs::remove_dir_all(&records)?;
    for n in 0.. {
        if fs::write(tree.join(format!("fill{n}")), b"").is_err() {
            break;
        }
    }
    let server = start(&root)?;
    let mut peer = server.caller(true)?;
    let reply = server.on(&mut peer, b"", &Kind::Fifo.create(b"more")?)?;
    assert_eq!(
        reply.status,
        crate::status::NO_SPACE.0,
        "CREATE with no room"
    );
    assert_eq!(staged_names(&tree)?, Vec::<PathBuf>::new());
    assert!(!tree.join("more").exists());
    Ok(())
}
