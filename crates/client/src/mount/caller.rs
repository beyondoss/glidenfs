//! Who made a request. The kernel says the user and group; the supplementary
//! groups are read from `/proc` only when something needs them, once per
//! request, and never kept beyond it: a program may change them.
use crate::nfs::Cred;
use std::cell::OnceCell;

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
}

/// The supplementary groups of process `pid`; none if it is gone.
fn groups_of(pid: u32) -> Vec<u32> {
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return Vec::new();
    };
    let line = status.lines().find_map(|line| line.strip_prefix("Groups:"));
    let groups = line.unwrap_or_default().split_whitespace();
    groups
        .filter_map(|g| g.parse().ok())
        .take(MOST_GROUPS)
        .collect()
}
