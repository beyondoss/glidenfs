//! Real file owners in the model (design: real file owners, sections 4.3 and
//! 4.7): three users of one export, the attributes of its files, and where the
//! server asks about them.
//!
//! The decisions are production's: [`owner_allowance`] for an open and a
//! COMMIT, and [`Approvals`] for I/O under a stateid. The order the server
//! asks them in is `volume/permission.rs`. Assumed: Linux's read and write
//! permission as [`kernel_allows`] writes it. Not modelled: execute counting
//! as read, directory permissions, the thread identity (the kernels' own
//! model, `owners_model.rs`) and COMMIT's exception for the open that made
//! its file read-only (no scenario makes one).

use super::disk::{Disk, USERS};
use crate::User;
use glidenfs_kernels::identity::Credentials;
use glidenfs_kernels::io_check::{Access, Approval, Approvals, Check, File, owner_allowance};
use std::vec;

pub const ROOT_USER: u8 = 0;
pub const OWNER: u8 = 1;
/// Neither the owner nor root, in the file's first group.
pub const MEMBER: u8 = 2;

pub const OWNER_UID: u32 = 1000;
pub const GROUP: u32 = 3000;

pub fn credentials(user: u8) -> Credentials {
    let (uid, gid, groups) = match user {
        ROOT_USER => (0, 0, vec![]),
        OWNER => (OWNER_UID, OWNER_UID, vec![]),
        _ => (2000, 2000, vec![GROUP]),
    };
    Credentials { uid, gid, groups }
}

/// What AUTH_SYS names on the wire, which the replay check compares.
pub fn wire_user(user: u8) -> User {
    let who = credentials(user);
    let mut gids = [0; 16];
    for (gid, group) in gids.iter_mut().zip(&who.groups) {
        *gid = *group;
    }
    User {
        uid: who.uid,
        gid: who.gid,
        gids,
    }
}

pub fn user_of(named: Option<User>) -> Option<u8> {
    (0..USERS as u8).find(|&u| named == Some(wire_user(u)))
}

/// Linux's read and write check, without ACLs.
fn kernel_allows(user: u8, access: Access, file: File) -> bool {
    let who = credentials(user);
    let shift = if who.uid == file.uid {
        6
    } else if who.gid == file.gid || who.groups.contains(&file.gid) {
        3
    } else {
        0
    };
    let wanted = match access {
        Access::Read => 0o4,
        Access::Write => 0o2,
        Access::Both => 0o6,
    };
    who.uid == 0 || (file.mode >> shift) & wanted == wanted
}

/// The access a share access of 1, 2 or 3 asks for.
pub fn share(access: u32) -> Access {
    match access {
        1 => Access::Read,
        2 => Access::Write,
        _ => Access::Both,
    }
}

/// May the user move these bytes now: what every I/O the server lets through
/// has to satisfy.
pub fn entitled(disk: &Disk, user: u8, inode: u8, access: Access) -> bool {
    disk.attrs
        .get(&inode)
        .is_none_or(|&file| credentials(user).uid == file.uid || kernel_allows(user, access, file))
}

/// Whether the mode itself refuses the user: it goes ahead on the owner's
/// allowance, or not at all.
pub fn against_mode(disk: &Disk, user: u8, inode: u8, access: Access) -> bool {
    disk.attrs
        .get(&inode)
        .is_some_and(|&file| !kernel_allows(user, access, file))
}

/// An open's check: the owner's allowance where the caller has it, else the
/// kernel.
pub fn may_open(disk: &Disk, user: u8, inode: u8, access: Access, allowance: bool) -> bool {
    disk.attrs.get(&inode).is_none_or(|&file| {
        owner_allowance(allowance, credentials(user).uid, file.uid) == Check::Allow
            || kernel_allows(user, access, file)
    })
}

/// Keep on `fd` the yes the user was given for `access`.
pub fn retain(disk: &mut Disk, user: u8, fd: u8, access: Access) {
    let Some(data) = disk.fds.get_mut(&fd) else {
        return;
    };
    let Some(&file) = disk.attrs.get(&data.inode) else {
        return;
    };
    let yes = &mut data.approved[usize::from(user)];
    if access != Access::Write {
        yes[0] = Some(file);
    }
    if access != Access::Read {
        yes[1] = Some(file);
    }
}

/// I/O through a descriptor State holds: the approval, else ask again.
pub fn permit_io(disk: &mut Disk, user: u8, fd: u8, access: Access) -> bool {
    let data = disk.fds[&fd];
    let Some(&file) = disk.attrs.get(&data.inode) else {
        return true;
    };
    let mut held = Approvals::new();
    for (who, yes) in (0u8..).zip(data.approved) {
        for (access, file) in [Access::Read, Access::Write].into_iter().zip(yes) {
            if let Some(file) = file {
                held.remember(Approval {
                    who: credentials(who),
                    access,
                    file,
                });
            }
        }
    }
    match held.check(&credentials(user), access, file) {
        Check::Allow => true,
        Check::Ask => {
            let allowed = kernel_allows(user, access, file);
            if allowed {
                retain(disk, user, fd, access);
            }
            allowed
        }
    }
}

/// COMMIT: the owner, or write permission now.
pub fn may_commit(disk: &Disk, user: u8, inode: u8) -> bool {
    may_open(disk, user, inode, Access::Write, true)
}
