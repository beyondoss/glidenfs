//! Two volumes of one confined server, over COMPOUNDs with AUTH_SYS users:
//! the server is in the host's user namespace and each volume is an idmapped
//! mount, so what kept one volume from another is the server's handles, its
//! walks and its ids (design-v2, "Consequence to prove first").
use super::forged::named_by_the_disk;
use super::*;
use crate::identity::{Owned, act_as_owners};
use crate::session::SysCred;
use crate::status::{ACCESS, BADOWNER, INVAL, PERM, STALE, SYMLINK};
use crate::volume::ext4::Ext4;
use crate::volume::{LockedRoot, Shares, VolumeRoot};
use glidenfs_kernels::claim::PortPolicy;
use glidenfs_kernels::identity::{PRIVATE, Policy, Window};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The host ids of the server's window here.
const BASE: u32 = 1 << 30;
const COUNT: u32 = 1 << 16;
/// Marks the child process: root, in a mount namespace of its own.
const CHILD: &str = "GLIDENFS_TWO_VOLUMES_CHILD";
const NAME: &str = "nfs::tests::volume::isolation::nothing_of_one_volume_is_reached_from_another";

const OP_CREATE: u32 = 6;
const OP_LOOKUP: u32 = 15;
const NF4DIR: u32 = 2;
/// FATTR4_OWNER (36) and OWNER_GROUP (37), in the second bitmap word.
const OWNER: u32 = 1 << 4;
const OWNER_GROUP: u32 = 1 << 5;
const WRITERS: u32 = 16;
const EACH: u32 = 50;

/// The idmapped view of one fixture's file system, unmounted before the
/// fixture removes its directory.
struct View(PathBuf);

impl View {
    fn of(disk: &Ext4) -> Result<Self> {
        let mount = disk.export();
        let mount = mount.parent().ok_or(BAD_XDR)?;
        // As `glidenfs-prepare` wants them on the disk: the server's own files
        // are the private id's.
        for name in ["", ".glidenfs-key", ".glidenfs-epoch"] {
            let path = if name.is_empty() {
                mount.to_owned()
            } else {
                mount.join(name)
            };
            chown(path, Some(PRIVATE), Some(PRIVATE))?;
        }
        fs::set_permissions(mount, fs::Permissions::from_mode(0o755))?;
        let view = mount.with_file_name("view");
        fs::create_dir(&view)?;
        let option = format!(
            "X-mount.idmap=0:{BASE}:{COUNT} {PRIVATE}:{}:1",
            BASE + COUNT
        );
        let done = Command::new("mount")
            .args(["--bind", "-o", &option])
            .args([mount, &view])
            .status()?;
        assert!(done.success(), "idmapped mount: {done}");
        Ok(Self(view))
    }

    /// The volume served from this view, as ADD makes one.
    fn served(&self) -> Result<Fixture> {
        let tree = fs::File::open(self.0.join("export"))?;
        let private = fs::File::open(&self.0)?;
        let root = VolumeRoot::within(tree, private)?;
        let mut volume = Volume::attach(
            LockedRoot::lock(root.tree)?,
            &root.private,
            1,
            true,
            Shares::solo(),
        )?;
        volume.serve_as(Owned {
            policy: Policy {
                window: COUNT,
                root_squash: false,
                forced: None,
            },
            ports: PortPolicy::Any,
        });
        volume.configure_recovery(b"scope")?;
        let members = crate::testing::members();
        let start = crate::export::Start {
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
}

impl Drop for View {
    fn drop(&mut self) {
        match Command::new("umount").arg("-l").arg(&self.0).status() {
            Ok(done) if done.success() => {}
            other => eprintln!("isolation fixture: umount: {other:?}"),
        }
    }
}

/// What a confined server keeps of the host, where its start binds it
/// (read-only): the durability check of a volume reads it there.
struct Kept;

const KEPT_OF_HOST: [&str; 2] = ["/sys/dev/block", "/proc/fs/ext4"];
/// The directories [`Kept`] makes, deepest first. The parent removes them: the
/// child has given up what it takes.
const MADE_FOR_IT: [&str; 7] = [
    "/host/sys/dev/block",
    "/host/sys/dev",
    "/host/sys",
    "/host/proc/fs/ext4",
    "/host/proc/fs",
    "/host/proc",
    "/host",
];

impl Kept {
    fn bound() -> Result<Self> {
        let kept = Self;
        for from in KEPT_OF_HOST {
            let at = format!("/host{from}");
            fs::create_dir_all(&at)?;
            let done = Command::new("mount")
                .args(["--bind", "-o", "ro", from, &at])
                .status()?;
            assert!(done.success(), "bind {from}: {done}");
        }
        Ok(kept)
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        for from in KEPT_OF_HOST {
            match Command::new("umount").arg(format!("/host{from}")).status() {
                Ok(done) if done.success() => {}
                other => eprintln!("isolation fixture: umount: {other:?}"),
            }
        }
    }
}

fn user(uid: u32) -> SysCred {
    SysCred {
        uid,
        gid: uid,
        gids: [u32::MAX; 16],
        count: 0,
    }
}

/// The status of one COMPOUND of `who` whose current filehandle is `fh`, or
/// the export root, then `op`.
fn ask(f: &Fixture, p: &mut Peer, who: u32, fh: Option<&[u8]>, op: &Output) -> Result<u32> {
    p.serial += 1;
    let mut x = f.steps(p.session, p.serial, &[PUTROOTFH])?;
    let mut count = 3;
    match fh {
        Some(fh) => {
            x.0.truncate(x.0.len() - 4);
            x.word(22);
            x.opaque(fh)?;
        }
        None => {
            x.word(OP_LOOKUP);
            x.opaque(b"v000")?;
            count += 1;
        }
    }
    x.0.extend_from_slice(&op.0);
    x.patch(8, count)?;
    let mut out = Output(Vec::with_capacity(crate::limits::LARGE_BUFFER));
    out.words(&[0, 1, 1, 0, 0, 0, 0]);
    let mut bindings = Bindings::default();
    let mut call = Call::new(x.0.len() + 64, &mut bindings);
    call.sys = Some(user(who));
    compound(&mut Input(&x.0), &mut out, &f.export, &mut call)?;
    let mut r = Input(&out.0);
    r.take(28)?;
    Ok(r.word()?)
}

fn getattr() -> Result<Output> {
    Ok(getattr_change())
}

fn lookup(name: &[u8]) -> Result<Output> {
    let mut op = Output::default();
    op.word(OP_LOOKUP);
    op.opaque(name)?;
    Ok(op)
}

fn mkdir(name: &[u8]) -> Result<Output> {
    let mut op = Output::default();
    op.words(&[OP_CREATE, NF4DIR]);
    op.opaque(name)?;
    op.words(&[0, 0]);
    Ok(op)
}

fn set_id(attribute: u32, value: u32) -> Result<Output> {
    let mut values = Output::default();
    values.opaque(value.to_string().as_bytes())?;
    let mut op = Output::default();
    op.words(&[OP_SETATTR, 0, 0, 0, 0, 2, 0, attribute]);
    op.opaque(&values.0)?;
    Ok(op)
}

fn owner(path: &Path) -> Result<(u32, u32)> {
    let m = fs::symlink_metadata(path)?;
    Ok((m.uid(), m.gid()))
}

// RFC 8881 §2.10.8.3 and §4.2.2: a client reaches what its export holds and
// nothing else, and §18.30.3: an owner the server cannot set changes nothing.
#[test]
fn nothing_of_one_volume_is_reached_from_another() -> Result<()> {
    if std::env::var_os(CHILD).is_none() {
        let status = Command::new("sudo")
            .args(["-n", "env", &format!("{CHILD}=1"), "unshare", "--mount"])
            .args(["--propagation", "private"])
            .arg(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture"])
            .status();
        // Each may be shared with another, or never have been made.
        let removed = Command::new("sudo")
            .args(["-n", "rmdir"])
            .args(MADE_FOR_IT)
            .status()?;
        let status = status?;
        assert!(status.success(), "child: {status}, rmdir: {removed}");
        return Ok(());
    }
    let (first, second) = (Ext4::new()?, Ext4::new()?);
    let (a_dir, b_dir) = (first.export(), second.export());
    // B's secret has an inode number A has no file at.
    for n in 0..64 {
        fs::write(b_dir.join(format!("filler{n}")), b"")?;
    }
    fs::write(b_dir.join("secret"), b"B's")?;
    fs::write(a_dir.join("mine"), b"A's")?;
    fs::set_permissions(a_dir.join("mine"), fs::Permissions::from_mode(0o600))?;
    chown(a_dir.join("mine"), Some(1000), Some(1000))?;
    symlink(&b_dir, a_dir.join("out"))?;
    fs::write(a_dir.join("unmapped"), b"")?;
    chown(a_dir.join("unmapped"), Some(COUNT), Some(COUNT))?;
    for dir in [&a_dir, &b_dir] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o1777))?;
    }
    let secret = named_by_the_disk(&b_dir.join("secret"))?;
    let key = named_by_the_disk(&a_dir.with_file_name(".glidenfs-key"))?;
    let (a_view, b_view) = (View::of(&first)?, View::of(&second)?);
    let _kept = Kept::bound()?;
    act_as_owners(Window::new(BASE, COUNT).ok_or(BAD_XDR)?)?;
    let (a, b) = (a_view.served()?, b_view.served()?);

    // Not this thread: the main one may not switch.
    std::thread::scope(|scope| {
        scope
            .spawn(|| -> Result<()> {
                let mut pa = a.caller(true)?;
                let mut pb = b.caller(true)?;
                let sealed = b.handle_of(&mut pb, b"secret")?;
                assert_eq!(
                    ask(&b, &mut pb, 0, Some(&sealed), &getattr()?)?,
                    0,
                    "control"
                );
                for who in [0, 1000] {
                    // By handle: B's, B's bare, and A's own private key.
                    for (label, fh) in [
                        ("B's handle", &sealed[..]),
                        ("B's inode", &secret[..]),
                        ("A's private key", &key[..]),
                    ] {
                        let got = ask(&a, &mut pa, who, Some(fh), &getattr()?)?;
                        assert_eq!(got, STALE.0, "{who}: {label}");
                    }
                }
                // By name: a link to B's tree is a link, and followed by nobody.
                let out = a.handle_of(&mut pa, b"out")?;
                assert_eq!(
                    ask(&a, &mut pa, 0, Some(&out), &lookup(b"secret")?)?,
                    SYMLINK.0
                );
                // By uid: nothing outside the window acts or owns, for root too.
                // Refused before SEQUENCE, so on a session of their own: the
                // slot does not move.
                let mut stranger = a.caller(true)?;
                for who in [COUNT, BASE, BASE + 1000, PRIVATE, u32::MAX - 2] {
                    stranger.serial = 1;
                    let got = ask(&a, &mut stranger, who, None, &getattr()?)?;
                    assert_eq!(got, ACCESS.0, "caller {who}");
                }
                let mine = a.handle_of(&mut pa, b"mine")?;
                for value in [COUNT, BASE, PRIVATE, u32::MAX] {
                    for attribute in [OWNER, OWNER_GROUP] {
                        let got = ask(&a, &mut pa, 0, Some(&mine), &set_id(attribute, value)?)?;
                        assert!(
                            [INVAL.0, PERM.0, BADOWNER.0].contains(&got),
                            "chown to {value}: {got}"
                        );
                    }
                }
                assert_eq!(owner(&a_dir.join("mine"))?, (1000, 1000), "unchanged");
                let got = ask(&a, &mut pa, 0, None, &lookup(b"unmapped")?)?;
                assert_ne!(got, 0, "a file of an id the volume does not have");
                // Root of the volume has its powers in it, a user has none.
                assert_eq!(ask(&a, &mut pa, 0, Some(&mine), &set_id(OWNER, 1001)?)?, 0);
                assert_eq!(owner(&a_dir.join("mine"))?, (1001, 1000));
                let got = ask(&a, &mut pa, 1000, Some(&mine), &set_id(OWNER, 1000)?)?;
                assert_eq!(got, PERM.0, "no longer its owner");
                Ok(())
            })
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })?;

    // Threads that switch identity at once, in both volumes: nothing is ever
    // made as another's.
    std::thread::scope(|scope| {
        let writers: Vec<_> = (0..WRITERS)
            .map(|writer| {
                let (f, volume) = if writer % 2 == 0 {
                    (&a, "a")
                } else {
                    (&b, "b")
                };
                scope.spawn(move || -> Result<()> {
                    let mut p = f.caller(true)?;
                    for n in 0..EACH {
                        let who = if writer < 2 { 0 } else { 2000 + writer };
                        let name = format!("{volume}-{writer}-{n}");
                        let got = ask(f, &mut p, who, None, &mkdir(name.as_bytes())?)?;
                        assert_eq!(got, 0, "{name}");
                    }
                    Ok(())
                })
            })
            .collect();
        writers.into_iter().try_for_each(|writer| {
            writer
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
    })?;
    for writer in 0..WRITERS {
        let (dir, other, volume) = if writer % 2 == 0 {
            (&a_dir, &b_dir, "a")
        } else {
            (&b_dir, &a_dir, "b")
        };
        let who = if writer < 2 { 0 } else { 2000 + writer };
        for n in 0..EACH {
            let name = format!("{volume}-{writer}-{n}");
            assert_eq!(owner(&dir.join(&name))?, (who, who), "{name}");
            assert!(
                !other.join(&name).try_exists()?,
                "{name} in the other volume"
            );
        }
    }
    drop((a, b));
    Ok(())
}
