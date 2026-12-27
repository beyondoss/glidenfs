//! Who made a request. The kernel says the user and group; the supplementary
//! groups are read from `/proc` only when something needs them, once per
//! request, and never kept beyond it: a program may change them.
use crate::nfs::Cred;
use std::cell::OnceCell;

/// Keeps a file's set-id bits through a change of it: `capabilities(7)`.
const CAP_FSETID: u64 = 1 << 4;
/// The most supplementary groups an AUTH_SYS credential carries (RFC 5531 §14).
const MOST_GROUPS: usize = 16;

/// The user of one request.
pub(super) struct Caller {
    pid: u32,
    uid: u32,
    gid: u32,
    cred: OnceCell<Cred>,
}

impl Caller {
    pub(super) fn new(pid: u32, uid: u32, gid: u32) -> Self {
        Self {
            pid,
            uid,
            gid,
            cred: OnceCell::new(),
        }
    }

    pub(super) fn uid(&self) -> u32 {
        self.uid
    }

    pub(super) fn gid(&self) -> u32 {
        self.gid
    }

    /// The whole credential, for a call that sends or keeps it.
    pub(super) fn cred(&self) -> &Cred {
        self.cred.get_or_init(|| Cred {
            uid: self.uid,
            gid: self.gid,
            groups: groups_of(self.pid),
        })
    }

    /// Whether the user is in group `gid`: the groups are read only if the
    /// request's own group is another.
    pub(super) fn member(&self, gid: u32) -> bool {
        gid == self.gid || self.cred().groups.contains(&gid)
    }

    /// Whether set-group-id without group execute stays on a file of group
    /// `gid`: the user is in it, or is root with `CAP_FSETID`. A change of
    /// owner asks this; a write by one with the capability never reaches us.
    /// Another user's capabilities are not looked at: in a user namespace of
    /// their own they would not count for the file.
    pub(super) fn keeps_group_id(&self, gid: u32) -> bool {
        self.member(gid) || (self.uid == 0 && has_fsetid(&status_of(self.pid)))
    }
}

/// `/proc`'s word on process `pid`; nothing if it is gone.
fn status_of(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default()
}

fn has_fsetid(status: &str) -> bool {
    let mask = status.lines().find_map(|line| line.strip_prefix("CapEff:"));
    let mask = mask.and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok());
    mask.is_some_and(|mask| mask & CAP_FSETID != 0)
}

/// The supplementary groups of process `pid`; none if it is gone.
fn groups_of(pid: u32) -> Vec<u32> {
    let status = status_of(pid);
    let line = status.lines().find_map(|line| line.strip_prefix("Groups:"));
    let groups = line.unwrap_or_default().split_whitespace();
    groups
        .filter_map(|g| g.parse().ok())
        .take(MOST_GROUPS)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privileges::{SetId, after_change};

    /// What xfstests generic/193 holds against Linux: root chowns a file with
    /// set-group-id, without group execute, of a group it is not in, and the
    /// bit stays. A unit test: this process need not be root.
    #[test]
    fn root_with_fsetid_keeps_set_group_id_of_another_group() {
        assert!(has_fsetid("Uid:\t0\nCapEff:\t000001ffffffffff\n"));
        assert!(!has_fsetid("CapEff:\t000001ffffffffef\n"));
        assert!(!has_fsetid(""));
        // This process's own status, asked about as another user's: the
        // capability is not looked at, and the group is not theirs.
        let other = Caller::new(std::process::id(), u32::MAX - 1, u32::MAX - 1);
        assert!(!other.keeps_group_id(u32::MAX - 2));
        assert!(other.keeps_group_id(u32::MAX - 1));
        let kept = SetId::Clear { member: true };
        assert_eq!(after_change(0o6644, kept), 0o2644);
    }
}
