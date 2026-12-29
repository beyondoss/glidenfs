//! Whether a READ or WRITE that State already accepted may use the kernel's
//! earlier approval, or must ask it again (design: real file owners, section
//! 4.3). State decides the stateid's access first, so the owner allowance
//! never widens a read-only open.
//!
//! The caller observes [`File`] before it asks the kernel, and stores that
//! observation in the [`Approval`]: a chmod between the two then asks again,
//! unless it is undone before the next I/O. State orders a mode or owner
//! change against I/O, so only an OPEN's own approval can see one. A yes for
//! read and write together is assumed to be a yes for each.
//!
//! [`Approvals`] is what one open file's descriptor keeps.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use crate::identity::Credentials;
use crate::switch::same_identity;
use alloc::vec::Vec;

use vstd::prelude::*;

verus! {

/// What an open or an I/O does with the data.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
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
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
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

/// The owner's allowance (nfsd's): where the operation gives it, the file's
/// owner goes ahead whatever the mode says. Anyone else is the kernel's to
/// answer.
pub fn owner_allowance(given: bool, caller: u32, owner: u32) -> (check: Check)
    ensures check is Allow <==> given && caller == owner,
{
    if given && caller == owner { Check::Allow } else { Check::Ask }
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
            let who = same_identity(&a.who, caller);
            let unchanged = a.file.uid == file.uid && a.file.gid == file.gid && a.file.mode == file.mode;
            who && a.access.covers(access) && unchanged
        },
        None => false,
    };
    if approved { Check::Allow } else { Check::Ask }
}

/// Approvals one descriptor keeps: enough for the users that share an open
/// file, few enough to search.
pub const APPROVALS: usize = 8;

/// The yeses the kernel gave about I/O through one descriptor, newest last.
#[derive(Debug)]
pub struct Approvals(Vec<Approval>);

impl Approvals {
    /// The approvals held.
    pub closed spec fn held(self) -> Seq<Approval> {
        self.0@
    }

    /// None yet.
    pub fn new() -> (r: Approvals)
        ensures r.held().len() == 0,
    {
        Approvals(Vec::new())
    }

    /// The approvals held, oldest first: what a successor process is given.
    pub fn list(&self) -> (r: &Vec<Approval>)
        ensures r@ == self.held(),
    {
        &self.0
    }

    /// [`io_check`] against every approval held: with none that still holds,
    /// only the owner is allowed without asking.
    pub fn check(&self, caller: &Credentials, access: Access, file: File) -> (check: Check)
        ensures
            check is Allow <==> caller.uid == file.uid || exists|i: int| 0 <= i < self.held().len()
                && still_approves(#[trigger] self.held()[i], crate::switch::actual(*caller), access, file),
    {
        let mut i = 0;
        while i < self.0.len()
            invariant
                i <= self.0.len(),
                forall|j: int| 0 <= j < i ==> !still_approves(
                    #[trigger] self.0@[j], crate::switch::actual(*caller), access, file),
            decreases self.0.len() - i,
        {
            #[allow(clippy::indexing_slicing)]
            let approval = &self.0[i];
            if let Check::Allow = io_check(caller, access, file, Some(approval)) {
                assert(caller.uid == file.uid || still_approves(
                    self.held()[i as int], crate::switch::actual(*caller), access, file));
                return Check::Allow;
            }
            i += 1;
        }
        io_check(caller, access, file, None)
    }

    /// Keep `approval`, giving up the oldest when full. Nothing else is added.
    pub fn remember(&mut self, approval: Approval)
        requires old(self).held().len() <= APPROVALS,
        ensures
            final(self).held().len() <= APPROVALS,
            final(self).held().len() > 0,
            final(self).held().last() == approval,
            forall|i: int| 0 <= i < final(self).held().len() - 1
                ==> old(self).held().contains(#[trigger] final(self).held()[i]),
    {
        if self.0.len() >= APPROVALS {
            self.0.remove(0);
        }
        let ghost kept = self.0@;
        proof {
            assert forall|i: int| 0 <= i < kept.len() implies old(self).held().contains(#[trigger] kept[i]) by {
                if old(self).held().len() >= APPROVALS {
                    assert(kept[i] == old(self).held()[i + 1]);
                } else {
                    assert(kept[i] == old(self).held()[i]);
                }
            }
        }
        self.0.push(approval);
        assert(self.0@ =~= kept.push(approval));
    }
}

} // verus!

impl Default for Approvals {
    fn default() -> Self {
        Self::new()
    }
}
