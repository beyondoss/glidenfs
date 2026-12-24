//! Set-id bits and capabilities, on the mount and on ext4 by the same calls.
use super::*;
use std::os::unix::{fs::PermissionsExt, fs::chown, process::CommandExt};

/// Not root, and no `CAP_FSETID`.
const NOBODY: u32 = 65534;
const OPERATION: &str = "GNFS_FUSE_OPERATION";
const PATH: &str = "GNFS_FUSE_PATH";
const CAPABILITY: &str = "security.capability";

/// One change, run as its own process so that it can be another user.
pub fn apply() -> io::Result<()> {
    let path = std::env::var_os(PATH)
        .map(PathBuf::from)
        .ok_or(io::ErrorKind::NotFound)?;
    match std::env::var(OPERATION).as_deref() {
        Ok("write") => OpenOptions::new().write(true).open(path)?.write_all(b"w"),
        Ok("truncate") => OpenOptions::new().write(true).open(path)?.set_len(1),
        Ok("open-truncate") => OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .map(drop),
        Ok("chown") => chown(path, None, Some(NOBODY)),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

/// `struct vfs_cap_data`, revision 2: one permitted capability.
fn capability() -> [u8; 20] {
    let mut value = [0; 20];
    value[..4].copy_from_slice(&0x0200_0000u32.to_le_bytes());
    value[4..8].copy_from_slice(&1u32.to_le_bytes());
    value
}

/// Make the file, change it as `uid`, and say what is left.
fn left(path: &Path, group: u32, mode: u32, operation: &str, uid: u32) -> io::Result<String> {
    std::fs::write(path, b"program")?;
    chown(path, Some(NOBODY), Some(group))?;
    std::fs::set_permissions(path, PermissionsExt::from_mode(mode))?;
    rustix::fs::setxattr(path, CAPABILITY, &capability(), XattrFlags::empty())?;
    let mut command = again("apply")?;
    command.env(OPERATION, operation).env(PATH, path);
    if uid != 0 {
        command.uid(uid).gid(uid);
    }
    check("the change failed", command.status()?.success())?;
    let mode = std::fs::metadata(path)?.mode() & 0o7777;
    let mut value = [0; 32];
    let kept = rustix::fs::getxattr(path, CAPABILITY, &mut value).is_ok();
    std::fs::remove_file(path)?;
    Ok(format!("{mode:o} capability={kept}"))
}

pub(super) fn as_ext4(m: &Mounts) -> io::Result<()> {
    let local = PathBuf::from("/var/tmp").join(format!("gnfs-privileges-{}", std::process::id()));
    std::fs::create_dir_all(&local)?;
    std::fs::set_permissions(&local, PermissionsExt::from_mode(0o755))?;
    let kind = rustix::fs::statfs(&local)?.f_type;
    // `EXT4_SUPER_MAGIC`: the reference has to be what is claimed.
    check(&format!("{local:?} is not ext4"), kind == 0xEF53)?;
    let mut rows = 0;
    let mut differ = Vec::new();
    for operation in ["write", "truncate", "open-truncate", "chown"] {
        // With and without group execute; writable by whoever is asked to.
        for mode in [0o6777, 0o6767] {
            // Root, and another user inside and outside the file's group.
            for (uid, group) in [(0, 0), (NOBODY, NOBODY), (NOBODY, 0)] {
                let name = format!("privileged-{rows}");
                rows += 1;
                let want = left(&local.join(&name), group, mode, operation, uid)?;
                let got = left(&m.a.join(&name), group, mode, operation, uid)?;
                if got != want {
                    differ.push(format!(
                        "{operation} {mode:o} uid {uid} group {group}: {got}, ext4 {want}"
                    ));
                }
            }
        }
    }
    std::fs::remove_dir(&local)?;
    println!("NOTE privileges: {rows} rows against ext4");
    check(&differ.join("; "), differ.is_empty())
}
