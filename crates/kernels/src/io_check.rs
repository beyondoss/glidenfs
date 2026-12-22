//! Whether a READ or WRITE that State already accepted may use the kernel's
//! earlier approval, or must ask it again (design: real file owners, section
//! 4.3). State decides the stateid's access first, so the owner allowance
//! never widens a read-only open.
//!
//! The caller observes [`File`] before it asks the kernel, and stores that
//! observation in the [`Approval`]: a chmod between the two then asks again.
//! A yes for read and write together is assumed to be a yes for each.
//!
//! Nothing calls this yet. Step 10 will.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use crate::identity::Credentials;
#[cfg(not(feature = "mut_approval_ignores_groups"))]
use crate::switch::same_identity;

use vstd::prelude::*;

verus! {

/// What an open or an I/O does with the data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    /// Read.
    Read,
    /// Write.
    Write,
    /// Both.
    Both,
}

impl Access {
    /// Whether approval of `self` approves `wanted`.
    pub open spec fn includes(self, wanted: Access) -> bool {
        self == Access::Both || self == wanted
    }

    fn covers(self, wanted: Access) -> (r: bool)
        ensures r == self.includes(wanted),
    {
        matches!(
            (self, wanted),
            (Access::Both, _) | (Access::Read, Access::Read) | (Access::Write, Access::Write)
        )
    }
}

/// The file attributes permission depends on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct File {
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Type and permission bits.
    pub mode: u32,
}

/// A yes from the kernel: who asked, for what, about which attributes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Approval {
    /// The credentials the kernel answered.
    pub who: Credentials,
    /// The access it allowed.
    pub access: Access,
    /// The file as observed before asking.
    pub file: File,
}

/// The verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Check {
    /// Do the I/O.
    Allow,
    /// Enter the caller and ask the kernel.
    Ask,
}

/// The approval is for these credentials, this access and this file as it is.
pub open spec fn still_approves(approval: Approval, caller: crate::switch::Actual, access: Access, file: File) -> bool {
    crate::switch::actual(approval.who) == caller && approval.access.includes(access) && approval.file == file
}

/// Owner allowance, else an unchanged approval, else ask. A non-owner with no
/// approval, or after any change of credentials, owner, group or mode, asks;
/// an opener whose file is unchanged does not.
pub fn io_check(caller: &Credentials, access: Access, file: File, approval: Option<&Approval>) -> (check: Check)
    ensures
        check is Allow <==> caller.uid == file.uid
            || (approval matches Some(a) && still_approves(*a, crate::switch::actual(*caller), access, file)),
{
    if caller.uid == file.uid {
        return Check::Allow;
    }
    let approved = match approval {
        Some(a) => {
            #[cfg(feature = "mut_approval_ignores_groups")]
            let who = a.who.uid == caller.uid && a.who.gid == caller.gid;
            #[cfg(not(feature = "mut_approval_ignores_groups"))]
            let who = same_identity(&a.who, caller);
            #[cfg(feature = "mut_approval_ignores_mode")]
            let unchanged = a.file.uid == file.uid && a.file.gid == file.gid;
            #[cfg(not(feature = "mut_approval_ignores_mode"))]
            let unchanged = a.file.uid == file.uid && a.file.gid == file.gid && a.file.mode == file.mode;
            who && a.access.covers(access) && unchanged
        },
        None => false,
    };
    if approved { Check::Allow } else { Check::Ask }
}

} // verus!
