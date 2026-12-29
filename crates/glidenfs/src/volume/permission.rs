//! What this server adds to the kernel's permission checks on an export with
//! real owners (design: real file owners, section 4.3): the owner's
//! allowance, execute counting as read, and the kernel's earlier yes for I/O
//! under a stateid. Every other check is the kernel's own.
use super::*;
use crate::status::ACCESS;
use glidenfs_kernels::io_check::{Access, Approval, Check, File as Observed, owner_allowance};
use rustix::fs::Access as Mask;

/// The access a share access of 1, 2 or 3 asks for.
fn share(access: u32) -> Access {
    match access {
        1 => Access::Read,
        2 => Access::Write,
        _ => Access::Both,
    }
}

/// The volume's id of a file's owner or group, to be compared with a
/// caller's: one that is none of the volume's equals no caller's.
fn owner_of(host: u32) -> u32 {
    disk::identity::volume_id(host).unwrap_or(u32::MAX)
}

/// The attributes permission depends on, as they are now.
fn observe(pin: &File) -> Result<Observed> {
    let m = pin.metadata()?;
    Ok(Observed {
        uid: owner_of(m.uid()),
        gid: owner_of(m.gid()),
        mode: m.mode(),
    })
}

fn remember(fd: &data::Descriptor, who: &AsCaller<'_>, access: u32, file: Observed) -> Result<()> {
    lock(&fd.approved)?.remember(Approval {
        who: who.who().clone(),
        access: share(access),
        file,
    });
    Ok(())
}

/// Ask the kernel, as the caller, about `access` to what `pin` names. A read
/// the file refuses is allowed where the caller may execute it.
fn kernel_allows(who: &AsCaller<'_>, pin: &File, access: Access) -> Result<()> {
    let mask = match access {
        Access::Read => Mask::READ_OK,
        Access::Write => Mask::WRITE_OK,
        Access::Both => Mask::READ_OK | Mask::WRITE_OK,
    };
    match disk::caller::may(who, pin, mask) {
        Err(Errno::ACCESS) if access == Access::Read && pin.metadata()?.is_file() => {
            disk::caller::may(who, pin, Mask::EXEC_OK)?;
            Ok(())
        }
        other => Ok(other?),
    }
}

impl Volume {
    /// Whether the caller may use what `pin` names for `access` (a share
    /// access), before anything is opened or changed. `owner` allows the
    /// file's owner whatever its mode says.
    pub(super) fn may_open(
        &self,
        who: &AsCaller<'_>,
        pin: &File,
        access: u32,
        owner: bool,
    ) -> Result<()> {
        if owner_allowance(owner, who.who().uid, owner_of(pin.metadata()?.uid())) == Check::Allow {
            return Ok(());
        }
        kernel_allows(who, pin, share(access))
    }

    /// A data descriptor of `pin` for this caller: the kernel's own open, or
    /// the server's where the caller may use the file all the same.
    pub(super) fn open_for(
        &self,
        who: &AsCaller<'_>,
        pin: &File,
        access: u32,
        owner: bool,
    ) -> Result<File> {
        match disk::caller::open(who, pin, access) {
            Err(ACCESS) => {
                self.may_open(who, pin, access, owner)?;
                disk::server::open_allowed(&AsServer::server(), pin, access)
            }
            opened => opened,
        }
    }

    /// The same, for an OPEN: the descriptor State will hold, with what the
    /// kernel said kept on it.
    pub(super) fn open_retained(
        &self,
        who: &AsCaller<'_>,
        pin: &File,
        access: u32,
        owner: bool,
    ) -> Result<std::sync::Arc<data::Descriptor>> {
        // Observed before asking: a chmod between the two asks again.
        let file = observe(pin)?;
        let opened = self.open_for(who, pin, access, owner)?;
        let fd = self
            .data_slots
            .retain(opened, Key::from(&pin.metadata()?), access)?;
        remember(&fd, who, access, file)?;
        Ok(fd)
    }

    /// Keep on `fd` that this user may use it as the file is now.
    pub(super) fn approve(
        &self,
        who: &AsCaller<'_>,
        pin: &File,
        fd: &data::Descriptor,
        access: u32,
    ) -> Result<()> {
        remember(fd, who, access, observe(pin)?)
    }

    /// Before I/O through a descriptor State holds, once State has accepted
    /// the stateid for this access (so the owner's allowance never widens a
    /// read-only open): the owner, an unchanged approval, or ask again.
    pub(super) fn permit_io(
        &self,
        who: &AsCaller<'_>,
        pin: &File,
        fd: &data::Descriptor,
        access: Access,
    ) -> Result<()> {
        let file = observe(pin)?;
        let check = lock(&fd.approved)?.check(who.who(), access, file);
        match check {
            Check::Allow => Ok(()),
            Check::Ask => {
                kernel_allows(who, pin, access)?;
                lock(&fd.approved)?.remember(Approval {
                    who: who.who().clone(),
                    access,
                    file,
                });
                Ok(())
            }
        }
    }

    /// COMMIT: the owner, or write permission now.
    pub(super) fn permit_commit(&self, who: &AsCaller<'_>, pin: &File) -> Result<()> {
        let metadata = pin.metadata()?;
        // §18.3: before any permission, which the owner of a symlink has too.
        disk::require_regular(&metadata)?;
        if owner_allowance(true, who.who().uid, owner_of(metadata.uid())) == Check::Allow {
            return Ok(());
        }
        kernel_allows(who, pin, Access::Write)
    }
}
