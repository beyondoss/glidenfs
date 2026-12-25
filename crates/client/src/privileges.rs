//! What a change takes away from a file. With `FUSE_HANDLE_KILLPRIV_V2` the
//! kernel no longer does it, nor asks for `security.capability` before every
//! write, so the file system does, on every write, truncation and change of
//! owner or group. `tests/cache` holds this against ext4 doing the same calls.

const SET_USER: u32 = 0o4000;
const SET_GROUP: u32 = 0o2000;
/// The set-user-id and set-group-id bits.
pub const SET_ID: u32 = SET_USER | SET_GROUP;
const GROUP_EXECUTE: u32 = 0o010;

/// What the kernel asks of the set-id bits with a change
/// (`FUSE_WRITE_KILL_SUIDGID`, `FATTR_KILL_SUIDGID`): it asks when the caller
/// lacks `CAP_FSETID`, and for every change of a file's owner or group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SetId {
    /// Keep them.
    Keep,
    /// Clear them. `member`: the caller is in the file's group, or has
    /// `CAP_FSETID` and changes its owner.
    Clear {
        /// Whether set-group-id without group execute stays.
        member: bool,
    },
}

/// The mode of a file after a write, truncation or change of owner that found
/// it as given. Its `security.capability` never survives, whoever asks.
/// Set-group-id without group execute marks no program, and goes only from a
/// caller outside the group.
pub fn after_change(mode: u32, set_id: SetId) -> u32 {
    let SetId::Clear { member } = set_id else {
        return mode;
    };
    let mut kept = mode & !SET_USER;
    if mode & GROUP_EXECUTE != 0 || !member {
        kept &= !SET_GROUP;
    }
    kept
}
